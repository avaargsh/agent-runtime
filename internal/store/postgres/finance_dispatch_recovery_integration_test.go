package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/startdispatch"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
)

// financeHistoryFixture is a deliberately synthetic, inspectable history
// verifier. Only the Runtime database and dispatcher are real in this test.
type financeHistoryFixture struct {
	t                   *testing.T
	lease               postgres.RuntimeStartLease
	starts, inspections int
	execution           string
}

func (f *financeHistoryFixture) Start(_ context.Context, l postgres.RuntimeStartLease) (string, error) {
	f.t.Helper()
	f.starts++
	if f.starts != 1 || l.Attempt != 1 {
		f.t.Fatal("attempted another external start")
	}
	f.lease = l
	return f.execution, nil
}
func (f *financeHistoryFixture) Inspect(_ context.Context, l postgres.RuntimeStartLease) (string, error) {
	f.t.Helper()
	f.inspections++
	if l.OutboxID != f.lease.OutboxID || l.RunID != f.lease.RunID ||
		l.TenantID != f.lease.TenantID || l.RunIntentID != f.lease.RunIntentID ||
		l.RequestDigest != f.lease.RequestDigest || l.WorkflowID != f.lease.WorkflowID ||
		l.Attempt <= f.lease.Attempt {
		f.t.Fatalf("recovery changed admission identity: %+v", l)
	}
	return f.execution, nil
}

// financeLostAck injects a caller-side error immediately before or after
// the real ACK commit; the identity transaction has already committed.
type financeLostAck struct {
	*postgres.Store
	committed bool
	err       error
}

func (f financeLostAck) AcknowledgeFinanceRuntimeStart(ctx context.Context, l postgres.RuntimeStartLease) error {
	if f.committed {
		if err := f.Store.AcknowledgeFinanceRuntimeStart(ctx, l); err != nil {
			return err
		}
	}
	return f.err
}

func TestFinanceDispatcherPostgresLostACKRecovery(t *testing.T) {
	for _, committed := range []bool{false, true} {
		name := "before-ack-commit"
		if committed {
			name = "after-ack-commit"
		}
		t.Run(name, func(t *testing.T) {
			pool, store := newTestStore(t)
			ctx := context.Background()
			req := testIntent()
			req.Input = []byte(`{"schema":"data-agent.finance-query.v1"}`)
			receipt, err := store.AcceptIntentWithPrincipal(ctx, req, trustedSnapshot())
			if err != nil {
				t.Fatal(err)
			}
			const execution = "98e5ca39-1427-4719-bdba-e31a188dea60"
			history := &financeHistoryFixture{t: t, execution: execution}
			lost := errors.New("injected ACK response loss")
			first, err := startdispatch.DispatchFinanceOnce(ctx, financeLostAck{store, committed, lost}, history, "first", time.Minute, time.Microsecond)
			if !errors.Is(err, lost) || !first.Found || first.Delivered || first.RunID != receipt.RunID ||
				first.ExecutionID != execution || first.AttemptID == "" || first.TurnID == "" {
				t.Fatalf("lost ACK did not retain identity: %+v %v", first, err)
			}
			assertState := func(expectDelivered bool) {
				t.Helper()
				var status, attempt, turn, actualExecution string
				var runs, attempts, turns, outbox, delivered, checkpoints int
				err := pool.QueryRow(ctx, `
					SELECT r.status,
					       (SELECT count(*) FROM runs),
					       (SELECT count(*) FROM runtime_run_attempts),
					       (SELECT count(*) FROM runtime_decision_turns),
					       (SELECT count(*) FROM runtime_outbox WHERE event_type='RUN_START_REQUESTED_FINANCE_V1'),
					       (SELECT count(delivered_at) FROM runtime_outbox WHERE event_type='RUN_START_REQUESTED_FINANCE_V1'),
					       (SELECT count(*) FROM runtime_decision_checkpoints),
					       a.run_attempt_id::text, d.turn_id::text, a.temporal_execution_id::text
					FROM runs r JOIN runtime_run_attempts a ON a.run_id=r.run_id
					JOIN runtime_decision_turns d ON d.run_attempt_id=a.run_attempt_id
					WHERE r.run_id=$1::uuid`, receipt.RunID).Scan(&status, &runs, &attempts, &turns, &outbox, &delivered, &checkpoints, &attempt, &turn, &actualExecution)
				if err != nil || status != "QUEUED" || runs != 1 || attempts != 1 || turns != 1 ||
					outbox != 1 || (delivered == 1) != expectDelivered || checkpoints != 0 ||
					attempt != first.AttemptID || turn != first.TurnID || actualExecution != execution {
					t.Fatalf("durable identity or authority drift: %s %d/%d/%d/%d/%d/%d %s/%s/%s %v",
						status, runs, attempts, turns, outbox, delivered, checkpoints, attempt, turn, actualExecution, err)
				}
			}
			assertState(committed)
			var attempts int
			var held, cleared bool
			if err := pool.QueryRow(ctx, `
				SELECT attempts,
				       COALESCE(lease_owner='first' AND lease_expires_at>clock_timestamp(),false),
				       lease_owner IS NULL AND lease_expires_at IS NULL
				FROM runtime_outbox WHERE outbox_id=$1::uuid`, history.lease.OutboxID).Scan(&attempts, &held, &cleared); err != nil ||
				attempts != 1 || held != !committed || cleared != committed {
				t.Fatalf("uncertain ACK changed lease unexpectedly: attempts=%d held=%v cleared=%v err=%v", attempts, held, cleared, err)
			}
			restarted := postgres.New(pool)
			if _, found, err := restarted.ClaimRuntimeStart(ctx, "legacy", time.Minute); err != nil || found {
				t.Fatalf("finance leaked into legacy profile: %v %v", found, err)
			}
			if !committed {
				// An expired original lease is recovered without sending a new Start.
				if _, err := pool.Exec(ctx, "UPDATE runtime_outbox SET lease_expires_at=clock_timestamp()-interval '1 second' WHERE outbox_id=$1::uuid", history.lease.OutboxID); err != nil {
					t.Fatal(err)
				}
				// A different execution must not replace the persisted one.
				history.execution = "11111111-1111-4111-8111-111111111111"
				wrong, err := startdispatch.DispatchFinanceOnce(ctx, restarted, history, "wrong-execution", time.Minute, time.Microsecond)
				if !errors.Is(err, postgres.ErrTemporalExecutionConflict) || wrong.Delivered {
					t.Fatalf("incorrect execution was adopted: %+v %v", wrong, err)
				}
				assertState(false)
				history.execution = execution
				recovered, err := startdispatch.DispatchFinanceOnce(ctx, restarted, history, "recovery", time.Minute, time.Microsecond)
				if err != nil || !recovered.Delivered || recovered.RunID != first.RunID || recovered.ExecutionID != first.ExecutionID ||
					recovered.AttemptID != first.AttemptID || recovered.TurnID != first.TurnID || history.inspections != 2 {
					t.Fatalf("recovery changed durable identity: %+v %v", recovered, err)
				}
			} else if history.inspections != 0 {
				t.Fatal("unexpected inspection of delivered lease")
			}
			assertState(true)
			wantAttempts := 1
			if !committed {
				wantAttempts = 3
			}
			if err := pool.QueryRow(ctx, "SELECT attempts FROM runtime_outbox WHERE outbox_id=$1::uuid", history.lease.OutboxID).Scan(&attempts); err != nil || attempts != wantAttempts {
				t.Fatalf("unexpected durable attempt count: got=%d want=%d err=%v", attempts, wantAttempts, err)
			}
			if err := restarted.AcknowledgeFinanceRuntimeStart(ctx, history.lease); !errors.Is(err, postgres.ErrRuntimeStartLeaseLost) {
				t.Fatalf("stale caller acknowledged: %v", err)
			}
			empty, err := startdispatch.DispatchFinanceOnce(ctx, restarted, history, "last", time.Minute, time.Microsecond)
			if err != nil || empty.Found || history.starts != 1 {
				t.Fatalf("delivered lease was replayed: %+v %v", empty, err)
			}
			t.Logf("finance PostgreSQL recovery preserved Run/Attempt/Turn; ACK committed initially=%v; start calls=%d; inspect calls=%d; synthetic history only", committed, history.starts, history.inspections)
		})
	}
}
