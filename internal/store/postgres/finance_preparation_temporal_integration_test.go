package postgres_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/activities"
	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/startdispatch"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/avaargsh/agent-runtime/internal/workflows"
	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/worker"
	"go.temporal.io/sdk/workflow"
	"google.golang.org/protobuf/proto"
)

// Hold the real dispatcher's ACK until an actual Worker read observes that
// the start is not delivered. The test never grants business permission.
type financePreparationBeforeACK struct {
	*postgres.Store
	denied chan struct{}
	once   sync.Once
}

func (s *financePreparationBeforeACK) LoadFinancePreparation(ctx context.Context, ref run.AcceptedDecisionRef, executionID string) (postgres.FinancePreparation, error) {
	got, err := s.Store.LoadFinancePreparation(ctx, ref, executionID)
	if errors.Is(err, postgres.ErrFinancePreparationDenied) {
		s.once.Do(func() { close(s.denied) })
	}
	return got, err
}

func (s *financePreparationBeforeACK) AcknowledgeFinanceRuntimeStart(ctx context.Context, lease postgres.RuntimeStartLease) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.denied:
		return s.Store.AcknowledgeFinanceRuntimeStart(ctx, lease)
	}
}

func TestFinancePreparationRealWorkerAfterACK(t *testing.T) {
	if os.Getenv("RUNTIME_TEMPORAL_INTEGRATION") != "1" {
		t.Skip("real Temporal CLI dev-server CI only")
	}
	pool, store := newTestStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	req := testIntent()
	req.Input = []byte(financePreparationFixture)
	accepted, err := store.AcceptIntentWithPrincipal(ctx, req, trustedSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	server, err := testsuite.StartDevServer(ctx, testsuite.DevServerOptions{
		CachedDownload: testsuite.CachedDownload{Version: "v1.10.0"},
		LogLevel:       "error",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	c := server.Client()
	observed := &financePreparationBeforeACK{Store: store, denied: make(chan struct{})}
	w := worker.New(c, run.FinancePreparationQueue, worker.Options{})
	w.RegisterWorkflowWithOptions(workflows.FinancePreparation, workflow.RegisterOptions{Name: run.FinancePreparationWorkflow})
	w.RegisterActivity(&activities.FinancePreparation{Store: observed})
	if err := w.Start(); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()

	counted := &financeCountingClient{Client: c}
	adapter, err := startdispatch.NewDisposableFinancePreparationStart(counted)
	if err != nil {
		t.Fatal(err)
	}
	result, err := startdispatch.DispatchFinanceOnce(ctx, observed, adapter, "preparation-real", time.Minute, time.Millisecond)
	if err != nil || !result.Delivered || result.RunID != accepted.RunID || counted.starts != 1 {
		t.Fatalf("dispatch did not preserve admitted identity: %v starts=%d", err, counted.starts)
	}
	var got run.FinancePreparationReceipt
	if err := c.GetWorkflow(ctx, accepted.WorkflowID, result.ExecutionID).Get(ctx, &got); err != nil {
		t.Fatal(err)
	}
	ref := run.AcceptedDecisionRef{TenantID: accepted.TenantID, RunID: accepted.RunID, WorkflowID: accepted.WorkflowID,
		RunIntentID: accepted.RunIntentID, RequestDigest: accepted.RequestDigest}
	if !got.Matches(ref, result.ExecutionID) || got.Turn.RunAttemptID != result.AttemptID || got.Turn.TurnID != result.TurnID {
		t.Fatal("preparation receipt changed durable identity")
	}
	var state string
	var attempts, turns, delivered, checkpoints int
	if err := pool.QueryRow(ctx, `SELECT status,
		(SELECT count(*) FROM runtime_run_attempts), (SELECT count(*) FROM runtime_decision_turns),
		(SELECT count(delivered_at) FROM runtime_outbox), (SELECT count(*) FROM runtime_decision_checkpoints)
		FROM runs WHERE run_id=$1::uuid`, accepted.RunID).Scan(&state, &attempts, &turns, &delivered, &checkpoints); err != nil ||
		state != "QUEUED" || attempts != 1 || turns != 1 || delivered != 1 || checkpoints != 0 {
		t.Fatalf("unexpected state: %s %d/%d/%d/%d %v", state, attempts, turns, delivered, checkpoints, err)
	}
	history := c.GetWorkflowHistory(ctx, accepted.WorkflowID, result.ExecutionID, false, enumspb.HISTORY_EVENT_FILTER_TYPE_ALL_EVENT)
	completed := false
	activityAttempts := int32(0)
	for history.HasNext() {
		event, err := history.Next()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := proto.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{"semanticRelease", "contextProjectionDigest", "metricIds", "finance-v1", "IssuerSPIFFEID", "PolicyRevision", "ConfigDigest"} {
			if bytes.Contains(raw, []byte(forbidden)) {
				t.Fatal("private query or principal field in history")
			}
		}
		if a := event.GetActivityTaskStartedEventAttributes(); a != nil {
			activityAttempts = a.GetAttempt()
		}
		if event.GetWorkflowExecutionCompletedEventAttributes() != nil {
			completed = true
		}
	}
	if !completed || activityAttempts < 2 {
		t.Fatalf("expected actual read retry and completed preparation: completed=%v attempts=%d", completed, activityAttempts)
	}
	t.Log("FINANCE_REAL_PREPARATION_PASS: starts=1 delivered=1 attempts=1 turns=1 checkpoints=0 read_retry=true")
}
