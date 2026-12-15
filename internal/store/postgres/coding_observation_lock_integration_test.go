package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestCodingObservationWaitsForCancellation(t *testing.T) {
	for _, isolation := range []string{"read committed", "repeatable read", "serializable"} {
		t.Run(isolation+"/model_reservation", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			pool, store, cp := deliveredCodingFixture(t, ctx)
			err := behindCodingCancellation(t, ctx, pool, cp.RunID, isolation, func(waiter *postgres.Store) error {
				reserved, err := waiter.ReserveDisposableModelObservation(ctx, cp)
				if reserved {
					return fmt.Errorf("model reservation granted (%v)", err)
				}
				return err
			})
			if !errors.Is(err, postgres.ErrModelReceiptDenied) {
				t.Errorf("expected model reservation denial, got %v", err)
			}
			assertModelObservation(t, ctx, store, cp, postgres.ModelObservationUnrecorded, postgres.ModelReceipt{})
		})

		for _, action := range []string{"issue_reservation", "issue_receipt"} {
			t.Run(isolation+"/"+action, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				pool, store, cp := issueObservationFixture(t, ctx)
				before, err := store.InspectDisposableIssueObservation(ctx, cp)
				if err != nil {
					t.Fatal(err)
				}
				if action == "issue_receipt" {
					var won bool
					before, won, err = store.ReserveDisposableIssueObservation(ctx, cp)
					if err != nil || !won {
						t.Fatalf("reserve issue: %t (%v)", won, err)
					}
				}
				err = behindCodingCancellation(t, ctx, pool, cp.RunID, isolation, func(waiter *postgres.Store) error {
					if action == "issue_receipt" {
						_, err := waiter.RecordDisposableIssueReceipt(ctx, cp, before.ToolExecutionID, before.IssueDigest)
						return err
					}
					_, won, err := waiter.ReserveDisposableIssueObservation(ctx, cp)
					if won {
						return fmt.Errorf("issue reservation granted (%v)", err)
					}
					return err
				})
				if !errors.Is(err, postgres.ErrIssueObservationDenied) {
					t.Errorf("expected issue observation denial, got %v", err)
				}
				if got, err := store.InspectDisposableIssueObservation(ctx, cp); err != nil || got != before {
					t.Fatalf("observation changed across cancellation: %+v (%v)", got, err)
				}
			})
		}
	}
}

// Hold the same shared Run lock as the cancellation writer. Commit only when
// PostgreSQL confirms the observation transaction is waiting on this writer.
func behindCodingCancellation(t *testing.T, ctx context.Context, pool *pgxpool.Pool, runID, isolation string, observe func(*postgres.Store) error) error {
	t.Helper()
	cfg := pool.Config()
	cfg.MaxConns = 1
	cfg.ConnConfig.RuntimeParams["default_transaction_isolation"] = isolation
	waiter, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer waiter.Close()
	var pid int32
	var actual string
	if err := waiter.QueryRow(ctx, "SELECT pg_backend_pid(), current_setting('default_transaction_isolation')").Scan(&pid, &actual); err != nil || actual != isolation {
		t.Fatalf("waiter default isolation %q, want %q (%v)", actual, isolation, err)
	}

	writer, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback(context.WithoutCancel(ctx))
	tag, err := writer.Exec(ctx, `INSERT INTO runtime_coding_cancel_requests (run_id, request_id)
		SELECT run_id, $2::uuid FROM runs WHERE run_id=$1::uuid FOR SHARE`, runID, uuid.NewString())
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("stage cancellation: %v (%v)", tag, err)
	}

	done := make(chan error, 1)
	go func() { done <- observe(postgres.New(waiter)) }()
	for {
		var blocked bool
		if err := writer.QueryRow(ctx, "SELECT pg_backend_pid() = ANY(pg_blocking_pids($1))", pid).Scan(&blocked); err != nil {
			t.Fatalf("check Run lock wait: %v", err)
		}
		if blocked {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("observation returned before cancellation committed: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
	if err := writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return <-done
}
