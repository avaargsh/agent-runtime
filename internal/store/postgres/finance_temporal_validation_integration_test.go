package postgres_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/startdispatch"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/testsuite"
)

// No Worker is started. This checks server-side admission history, not
// finance workflow execution or authorization of any business effect.
func TestFinanceTemporalStartValidation(t *testing.T) {
	if os.Getenv("RUNTIME_TEMPORAL_INTEGRATION") != "1" {
		t.Skip("real Temporal CLI dev-server CI only")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	server, err := testsuite.StartDevServer(ctx, testsuite.DevServerOptions{
		CachedDownload: testsuite.CachedDownload{Version: "v1.10.0"},
		LogLevel:       "error",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	c := server.Client()

	t.Run("lost_start_ack", func(t *testing.T) {
		pool, store := newTestStore(t)
		req := testIntent()
		req.Input = []byte(`{"schema":"data-agent.finance-query.v1"}`)
		receipt, err := store.AcceptIntentWithPrincipal(ctx, req, trustedSnapshot())
		if err != nil {
			t.Fatal(err)
		}
		lost := &lostStartACK{Client: c}
		verifier, err := startdispatch.NewDisposableFinanceStart(lost)
		if err != nil {
			t.Fatal(err)
		}
		first, err := startdispatch.DispatchFinanceOnce(ctx, store, verifier, "first", time.Minute, time.Millisecond)
		if !errors.Is(err, startdispatch.ErrUnverifiedStart) || !first.Found || first.Delivered || lost.calls != 1 {
			t.Fatalf("lost start ACK was incorrectly delivered: %+v %v starts=%d", first, err, lost.calls)
		}
		time.Sleep(20 * time.Millisecond)
		second, err := startdispatch.DispatchFinanceOnce(ctx, postgres.New(pool), verifier, "recovery", time.Minute, time.Millisecond)
		if err != nil || !second.Delivered || second.RunID != receipt.RunID ||
			second.ExecutionID == "" || second.AttemptID == "" || second.TurnID == "" || lost.calls != 1 {
			t.Fatalf("inspect-only recovery failed: %+v %v starts=%d", second, err, lost.calls)
		}
		var status, execution, attempt, turn string
		var attempts, delivered, checkpoints int
		err = pool.QueryRow(ctx, `
			SELECT r.status, a.temporal_execution_id::text, a.run_attempt_id::text, d.turn_id::text,
			       o.attempts, (SELECT count(delivered_at) FROM runtime_outbox),
			       (SELECT count(*) FROM runtime_decision_checkpoints)
			FROM runs r JOIN runtime_run_attempts a ON a.run_id=r.run_id
			JOIN runtime_decision_turns d ON d.run_attempt_id=a.run_attempt_id
			JOIN runtime_outbox o ON o.aggregate_id=r.run_id
			WHERE r.run_id=$1::uuid AND o.event_type='RUN_START_REQUESTED_FINANCE_V1'`, receipt.RunID).
			Scan(&status, &execution, &attempt, &turn, &attempts, &delivered, &checkpoints)
		if err != nil || status != "QUEUED" || execution != second.ExecutionID || attempt != second.AttemptID ||
			turn != second.TurnID || attempts != 2 || delivered != 1 || checkpoints != 0 {
			t.Fatalf("unexpected durable state: %s %s %s %s %d/%d/%d %v",
				status, execution, attempt, turn, attempts, delivered, checkpoints, err)
		}
		if _, found, err := store.ClaimRuntimeStart(ctx, "legacy", time.Minute); err != nil || found {
			t.Fatalf("finance event leaked into legacy queue: %v %v", found, err)
		}
		t.Logf("FINANCE_TEMPORAL_START_RECOVERY_PASS: execution=%s starts=%d delivered=%d", execution, lost.calls, delivered)
	})

	for _, phase := range []string{"wrong_workflow", "wrong_queue", "wrong_payload", "missing_history"} {
		t.Run(phase, func(t *testing.T) {
			pool, store := newTestStore(t)
			req := testIntent()
			req.Input = []byte(`{"schema":"data-agent.finance-query.v1"}`)
			receipt, err := store.AcceptIntentWithPrincipal(ctx, req, trustedSnapshot())
			if err != nil {
				t.Fatal(err)
			}
			lease, found, err := store.ClaimFinanceRuntimeStart(ctx, "first", time.Minute)
			if err != nil || !found {
				t.Fatalf("claim: %v %v", found, err)
			}
			if err := store.ReleaseFinanceRuntimeStart(ctx, lease, time.Millisecond); err != nil {
				t.Fatal(err)
			}
			if phase != "missing_history" {
				name, queue := startdispatch.FinanceValidationWorkflow, startdispatch.FinanceValidationQueue
				input := startdispatch.ProbeInput{
					TenantID: lease.TenantID, RunID: lease.RunID, RunIntentID: lease.RunIntentID,
					RequestDigest: lease.RequestDigest, WorkflowID: lease.WorkflowID,
				}
				switch phase {
				case "wrong_workflow":
					name = startdispatch.DevelopmentWorkflow
				case "wrong_queue":
					queue = startdispatch.DevelopmentQueue
				case "wrong_payload":
					input.TenantID = "other-tenant"
				}
				if _, err := c.ExecuteWorkflow(ctx, client.StartWorkflowOptions{
					ID: receipt.WorkflowID, TaskQueue: queue,
				}, name, input); err != nil {
					t.Fatal(err)
				}
			}
			lost := &lostStartACK{Client: c}
			verifier, err := startdispatch.NewDisposableFinanceStart(lost)
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(20 * time.Millisecond)
			got, err := startdispatch.DispatchFinanceOnce(ctx, store, verifier, "recovery", time.Minute, time.Millisecond)
			want := startdispatch.ErrExecutionConflict
			if phase == "missing_history" {
				want = startdispatch.ErrUnverifiedStart
			}
			if !errors.Is(err, want) || !got.Found || got.Delivered || lost.calls != 0 {
				t.Fatalf("unverified history was adopted or restarted: %+v %v starts=%d", got, err, lost.calls)
			}
			var delivered, attempts, turns int
			if err := pool.QueryRow(ctx, `SELECT
				(SELECT count(delivered_at) FROM runtime_outbox),
				(SELECT count(*) FROM runtime_run_attempts),
				(SELECT count(*) FROM runtime_decision_turns)`).Scan(&delivered, &attempts, &turns); err != nil ||
				delivered != 0 || attempts != 0 || turns != 0 {
				t.Fatalf("unverified history wrote durable identity: %d/%d/%d %v", delivered, attempts, turns, err)
			}
		})
	}
}
