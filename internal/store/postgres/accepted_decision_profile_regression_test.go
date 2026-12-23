package postgres_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/startdispatch"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"go.temporal.io/sdk/client"
)

type interceptedDecisionStart struct {
	client.Client
	workflowID string
}

func (s *interceptedDecisionStart) ExecuteWorkflow(_ context.Context, options client.StartWorkflowOptions, _ interface{}, _ ...interface{}) (client.WorkflowRun, error) {
	s.workflowID = options.ID
	// No Temporal request or external side effect. This exercises the
	// real SQL lease selection up to the external call boundary.
	return nil, errors.New("fixture intercept before network")
}

func acceptedDecisionRef(receipt run.IntentReceipt) run.AcceptedDecisionRef {
	return run.AcceptedDecisionRef{TenantID: receipt.TenantID, RunID: receipt.RunID, WorkflowID: receipt.WorkflowID, RunIntentID: receipt.RunIntentID, RequestDigest: receipt.RequestDigest}
}

func TestAcceptedDecisionStartDoesNotConsumeEarlierIssueGoal(t *testing.T) {
	pool, store := newTestStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	first := testIntent()
	first.Input = []byte(disposableCodingIssueFixture)
	issue, err := store.AcceptIntentWithPrincipal(ctx, first, trustedSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	next := testIntent()
	next.RunIntentID = "22222222-2222-4222-8222-222222222222"
	next.Input = []byte(`{"objective":"sre_incident_triage","service":"billing","signal":"errors"}`)
	decision, err := store.AcceptIntentWithPrincipal(ctx, next, trustedSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	interceptor := &interceptedDecisionStart{}
	wrong, err := startdispatch.DispatchAcceptedDecisionOnce(ctx, store, interceptor, acceptedDecisionRef(issue), "decision-wrong", time.Minute, time.Millisecond)
	if !errors.Is(err, run.ErrDecisionPreparationDenied) || wrong.Found || interceptor.workflowID != "" {
		t.Fatal("invalid new Issue dispatch was not denied before network")
	}
	result, _ := startdispatch.DispatchAcceptedDecisionOnce(ctx, store, interceptor, acceptedDecisionRef(decision), "decision-preflight", time.Minute, time.Millisecond)
	var issueAttempts, decisionAttempts int
	if err := pool.QueryRow(ctx, `SELECT (SELECT attempts FROM runtime_outbox WHERE aggregate_id=$1::uuid),
        (SELECT attempts FROM runtime_outbox WHERE aggregate_id=$2::uuid)`, issue.RunID, decision.RunID).Scan(&issueAttempts, &decisionAttempts); err != nil {
		t.Fatal(err)
	}
	if result.RunID != decision.RunID || interceptor.workflowID != decision.WorkflowID || issueAttempts != 0 || decisionAttempts != 1 {
		t.Fatalf("wrong start profile claimed: issue attempts=%d; SRE attempts=%d; external call selected Issue=%v; expected only SRE lease", issueAttempts, decisionAttempts, interceptor.workflowID == issue.WorkflowID)
	}
}

func TestAcceptedDecisionStartRejectsWrongRefAndOpenBreakerBeforeClaim(t *testing.T) {
	pool, store := newTestStore(t)
	ctx := context.Background()
	command := testIntent()
	command.Input = []byte(`{"objective":"sre_incident_triage","service":"payments","signal":"latency"}`)
	accepted, err := store.AcceptIntentWithPrincipal(ctx, command, trustedSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	ref := acceptedDecisionRef(accepted)
	wrong := ref
	wrong.RequestDigest = "sha256:" + strings.Repeat("b", 64)
	if _, found, err := store.ClaimAcceptedDecisionStart(ctx, wrong, "wrong-digest", time.Minute); err != nil || found {
		t.Fatalf("wrong source digest claimed: %v %v", found, err)
	}
	wrong = ref
	wrong.TenantID = "other-tenant"
	if _, found, err := store.ClaimAcceptedDecisionStart(ctx, wrong, "wrong-tenant", time.Minute); err != nil || found {
		t.Fatalf("wrong tenant claimed: %v %v", found, err)
	}
	initial, err := store.GetRunBreaker(ctx, ref.TenantID, ref.RunID)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := initial.Trip("UNAUTHORIZED_EGRESS", "profile-open-breaker", initial.UpdatedAt.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CompareAndSwapBreaker(ctx, initial.Version, opened); err != nil {
		t.Fatal(err)
	}
	if _, found, err := store.ClaimAcceptedDecisionStart(ctx, ref, "blocked", time.Minute); !errors.Is(err, run.ErrDecisionPreparationDenied) || found {
		t.Fatalf("open breaker claimed: %v %v", found, err)
	}
	var attempts int
	if err := pool.QueryRow(ctx, "SELECT attempts FROM runtime_outbox WHERE aggregate_id=$1::uuid", ref.RunID).Scan(&attempts); err != nil || attempts != 0 {
		t.Fatalf("denied request mutated outbox: %d %v", attempts, err)
	}
}

func TestAcceptedDecisionStartOneClaimAndFencedRetry(t *testing.T) {
	_, store := newTestStore(t)
	ctx := context.Background()
	command := testIntent()
	command.Input = []byte(`{"objective":"sre_incident_triage","service":"payments","signal":"latency"}`)
	receipt, err := store.AcceptIntentWithPrincipal(ctx, command, trustedSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	ref := acceptedDecisionRef(receipt)
	type claim struct {
		lease postgres.RuntimeStartLease
		found bool
		err   error
	}
	out := make(chan claim, 2)
	start := make(chan struct{})
	for _, owner := range []string{"exact-a", "exact-b"} {
		go func(owner string) {
			<-start
			l, f, e := store.ClaimAcceptedDecisionStart(ctx, ref, owner, time.Minute)
			out <- claim{l, f, e}
		}(owner)
	}
	close(start)
	a, b := <-out, <-out
	if a.err != nil || b.err != nil || a.found == b.found {
		t.Fatalf("expected one exact lease: %v/%v", a.err, b.err)
	}
	winning := a.lease
	if b.found {
		winning = b.lease
	}
	if winning.RunID != ref.RunID || winning.Attempt != 1 {
		t.Fatal("wrong target or first attempt")
	}
	if err := store.ReleaseRuntimeStart(ctx, winning, time.Microsecond); err != nil {
		t.Fatal(err)
	}
	retry, found, err := store.ClaimAcceptedDecisionStart(ctx, ref, "exact-retry", time.Minute)
	if err != nil || !found || retry.Attempt != 2 || retry.OutboxID != winning.OutboxID {
		t.Fatal("identity changed on recovery")
	}
	if err := store.AcknowledgeRuntimeStart(ctx, winning); !errors.Is(err, postgres.ErrRuntimeStartLeaseLost) {
		t.Fatalf("stale ACK accepted: %v", err)
	}
}
