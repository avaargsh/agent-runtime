package postgres_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/executionsafety"
	"github.com/avaargsh/agent-runtime/internal/guard"
	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

func guardProposalFixture(t *testing.T) (*pgxpool.Pool, *postgres.Store, run.DecisionCheckpoint, run.DecisionContinuationReceipt, guard.Binding, guard.Selection) {
	t.Helper()
	pool, store := newTestStore(t)
	ctx := context.Background()
	command := testIntent()
	command.Input = []byte(`{"objective":"sre_incident_triage","service":"payments","signal":"latency"}`)
	principal := trustedSnapshot()
	principal.ActorID = principal.SubjectID
	accepted, err := store.AcceptIntentWithPrincipal(ctx, command, principal)
	if err != nil {
		t.Fatal(err)
	}
	ref := run.AcceptedDecisionRef{TenantID: accepted.TenantID, RunID: accepted.RunID, WorkflowID: accepted.WorkflowID, RunIntentID: accepted.RunIntentID, RequestDigest: accepted.RequestDigest}
	cp, err := store.PrepareAcceptedDecision(ctx, ref, "11111111-2222-4333-8444-555555555555")
	if err != nil {
		t.Fatal(err)
	}
	a, err := store.GetDecisionAuthority(ctx, ref.TenantID, ref.RunID, cp.TurnID)
	if err != nil {
		t.Fatal(err)
	}
	receipt := testContinuationReceipt(t, a)
	binding := guard.Binding{AgentReleaseID: a.AgentReleaseID, ConfigDigest: a.ConfigDigest, PolicyRevision: a.PolicyRevision, ResourceRef: "payments",
		Policy: executionsafety.ToolPolicy{CapabilityID: "sre.metrics.read", CapabilityVersion: "1.0.0", PolicyDigest: "sha256:" + strings.Repeat("c", 64), EffectClass: executionsafety.EffectReadOnly, Idempotent: true}}
	selection := guard.Selection{PlanID: "plan-1", StepID: "step-1", CapabilityID: binding.Policy.CapabilityID, CapabilityVersion: binding.Policy.CapabilityVersion, ResourceRef: "payments"}
	return pool, store, cp, receipt, binding, selection
}

// Real PostgreSQL with a synthetic receipt; transport and independent Guard
// verification are tested separately by the same-Run composed fixture.
func TestAcceptedGuardProposalCommitAndLink(t *testing.T) {
	pool, store, cp, receipt, binding, selection := guardProposalFixture(t)
	ctx := context.Background()
	if _, err := store.CommitAcceptedGuardProposal(ctx, receipt, binding, selection); err == nil {
		t.Fatal("unaccepted receipt committed")
	}
	if _, err := store.AcceptDecisionContinuation(ctx, receipt.Authority, receipt); err != nil {
		t.Fatal(err)
	}
	bad := receipt
	bad.RecordSHA256 = strings.Repeat("f", 64)
	if _, err := store.CommitAcceptedGuardProposal(ctx, bad, binding, selection); err == nil {
		t.Fatal("changed receipt committed")
	}
	invalid := binding
	invalid.Policy.RequiresConfirmation = true
	if _, err := store.CommitAcceptedGuardProposal(ctx, receipt, invalid, selection); err == nil {
		t.Fatal("missing confirmation committed")
	}
	wrongResource := selection
	wrongResource.ResourceRef = "unrelated-service"
	wrongBinding := binding
	wrongBinding.ResourceRef = wrongResource.ResourceRef
	if _, err := store.CommitAcceptedGuardProposal(ctx, receipt, wrongBinding, wrongResource); err == nil {
		t.Fatal("wrong committed SRE target admitted")
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM runtime_proposals").Scan(&n); err != nil || n != 0 {
		t.Fatalf("denied proposal persisted %d %v", n, err)
	}
	// Multiple concurrent callers share the canonical Run lock and existing
	// Turn and proposal uniqueness. A lost local ACK needs no second intent.
	const attempts = 8
	results := make(chan executionsafety.Proposal, attempts)
	errs := make(chan error, attempts)
	var wg sync.WaitGroup
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, err := postgres.New(pool).CommitAcceptedGuardProposal(ctx, receipt, binding, selection)
			if err != nil {
				errs <- err
				return
			}
			results <- p
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	var committed executionsafety.Proposal
	for p := range results {
		if committed.ID == "" {
			committed = p
		}
		if p != committed || p.State != executionsafety.ProposalCommitAuthorized || p.Version != 3 || p.GuardOperationID != "" {
			t.Fatalf("commit mismatch %+v", p)
		}
	}
	if committed.RunID != cp.RunID || committed.TurnID != cp.TurnID {
		t.Fatal("wrong durable coordinates")
	}
	other := selection
	other.PlanID = "different-plan"
	if _, err := store.CommitAcceptedGuardProposal(ctx, receipt, binding, other); !errors.Is(err, postgres.ErrProposalIdentityConflict) {
		t.Fatalf("same step changed selector %v", err)
	}
	link := executionsafety.GuardOperationLink{TenantID: committed.TenantID, ProposalID: committed.ID, GuardSubmissionKey: committed.GuardSubmissionKey, ActionRequestDigest: committed.ActionRequestDigest, OperationID: "11111111-2222-4333-8444-555555555556"}
	p, err := store.LinkGuardOperation(ctx, link)
	if err != nil || p.State != executionsafety.ProposalSubmittedToGuard || p.Version != 4 {
		t.Fatalf("link %v %+v", err, p)
	}
	replay, err := postgres.New(pool).CommitAcceptedGuardProposal(ctx, receipt, binding, selection)
	if err != nil || replay != p {
		t.Fatalf("replay %v %+v", err, replay)
	}
	if replay, err = store.LinkGuardOperation(ctx, link); err != nil || replay != p {
		t.Fatalf("link replay %v %+v", err, replay)
	}
	var intents, proposals, events, links int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM runtime_turn_intents),(SELECT count(*) FROM runtime_proposals),
        (SELECT count(*) FROM runtime_execution_outbox),(SELECT count(*) FROM runtime_execution_outbox WHERE event_type='GuardOperationLinked')`).Scan(&intents, &proposals, &events, &links); err != nil || intents != 1 || proposals != 1 || events != 5 || links != 1 {
		t.Fatalf("ledger %d %d %d %d %v", intents, proposals, events, links, err)
	}
	if err := store.AdvanceTurnIntent(ctx, cp.TenantID, cp.RunID, cp.TurnID, 1, 2, true); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CommitAcceptedGuardProposal(ctx, receipt, binding, selection); !errors.Is(err, postgres.ErrTurnRevisionConflict) {
		t.Fatalf("revised turn re-admitted %v", err)
	}
	if historical, err := store.GetProposal(ctx, cp.TenantID, p.ID); err != nil || historical != p {
		t.Fatal("historical link lost")
	}
	if err := store.CancelPreparedDecision(ctx, cp.AcceptedDecisionRef, cp.ExecutionID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CommitAcceptedGuardProposal(ctx, receipt, binding, selection); err == nil {
		t.Fatal("cancelled run re-admitted")
	}
}

func TestAcceptedGuardProposalFailsAtomicallyOnAuditError(t *testing.T) {
	pool, store, _, receipt, binding, selection := guardProposalFixture(t)
	ctx := context.Background()
	if _, err := store.AcceptDecisionContinuation(ctx, receipt.Authority, receipt); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `CREATE FUNCTION reject_commit_event() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF NEW.event_type='ProposalCommitAuthorized' THEN RAISE EXCEPTION 'injected audit failure'; END IF; RETURN NEW; END;$$;
       CREATE TRIGGER reject_commit_event BEFORE INSERT ON runtime_execution_outbox FOR EACH ROW EXECUTE FUNCTION reject_commit_event()`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CommitAcceptedGuardProposal(ctx, receipt, binding, selection); err == nil {
		t.Fatal("injected failure committed")
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM runtime_turn_intents)+(SELECT count(*) FROM runtime_proposals)+(SELECT count(*) FROM runtime_execution_outbox)`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("partial transaction %d %v", n, err)
	}
}

// Foreign-key checks on the existing TurnIntent/Run relation need KEY SHARE
// on the Run row while a correction retains its Turn row lock. The admission
// transaction must fence Run status without creating a lock-order cycle.
func TestAcceptedGuardProposalRunFenceAllowsForeignKeyCheck(t *testing.T) {
	pool, store, cp, receipt, binding, selection := guardProposalFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := store.AcceptDecisionContinuation(ctx, receipt.Authority, receipt); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateTurnIntent(ctx, postgres.TurnIntent{TenantID: cp.TenantID, RunID: cp.RunID, TurnID: cp.TurnID, Revision: 1, Complete: true}); err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, "SELECT 1 FROM runtime_turn_intents WHERE tenant_id=$1 AND run_id=$2::uuid AND turn_id=$3 FOR UPDATE", cp.TenantID, cp.RunID, cp.TurnID); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() { _, err := store.CommitAcceptedGuardProposal(ctx, receipt, binding, selection); finished <- err }()
	for {
		var waiting bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND wait_event_type='Lock' AND query LIKE '%runtime_turn_intents%')`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-finished:
			t.Fatalf("admission did not wait for correction: %v", err)
		case <-ctx.Done():
			t.Fatal("admission did not reach Turn row lock")
		case <-time.After(20 * time.Millisecond):
		}
	}
	short, stop := context.WithTimeout(ctx, time.Second)
	_, err = tx.Exec(short, "SELECT 1 FROM runs WHERE tenant_id=$1 AND run_id=$2::uuid FOR KEY SHARE", cp.TenantID, cp.RunID)
	stop()
	if err != nil {
		t.Fatalf("Run fence blocks FK key-share while holding Turn lock: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-finished; err != nil {
		t.Fatalf("admission failed after correction lock released: %v", err)
	}
}
