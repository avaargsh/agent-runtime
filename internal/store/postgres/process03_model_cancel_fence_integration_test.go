package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/google/uuid"
)

// A committed cancellation is a fence against a new model reservation.
// This store fixture tests persisted state, not a real provider invocation.
func TestProcess03ModelReservationAfterCommittedCancellation(t *testing.T) {
	for _, prebind := range []bool{true, false} {
		name := "bound"
		if prebind {
			name = "prebind"
		}
		t.Run(name, func(t *testing.T) {
			pool, store := newTestStore(t)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := testIntent()
			cmd.Input = []byte(disposableCodingIssueFixture)
			accepted, err := store.AcceptIntentWithPrincipal(ctx, cmd, trustedSnapshot())
			if err != nil {
				t.Fatal(err)
			}
			ref := run.AcceptedCodingRef{
				TenantID: accepted.TenantID, RunID: accepted.RunID, WorkflowID: accepted.WorkflowID,
				RunIntentID: accepted.RunIntentID, RequestDigest: accepted.RequestDigest,
			}
			requestID := uuid.NewString()
			if prebind {
				if _, err := store.RecordPendingCodingCancelRequest(ctx, ref, requestID); err != nil {
					t.Fatal(err)
				}
			}
			cp, err := store.PrepareDisposableCoding(ctx, ref, uuid.NewString())
			if err != nil {
				t.Fatal(err)
			}
			lease, found, err := store.ClaimRuntimeStart(ctx, "process03-cancel-fence", time.Minute)
			if err != nil || !found || lease.RunID != cp.RunID {
				t.Fatalf("claim fixture: %+v (%v)", lease, err)
			}
			if err := store.AcknowledgeRuntimeStart(ctx, lease); err != nil {
				t.Fatal(err)
			}
			if !prebind {
				if _, err := store.RecordCodingCancelRequest(ctx, ref, cp.ExecutionID, requestID); err != nil {
					t.Fatal(err)
				}
			}
			reopened := postgres.New(pool)
			saved, err := reopened.InspectCodingCancelRequest(ctx, ref, cp.ExecutionID)
			if err != nil || saved.RequestID != requestID {
				t.Fatalf("committed cancellation missing: %+v (%v)", saved, err)
			}
			reserved, err := reopened.ReserveDisposableModelObservation(ctx, cp)
			if reserved || !errors.Is(err, postgres.ErrModelReceiptDenied) {
				t.Errorf("committed cancellation did not fence new model reservation: %t (%v)", reserved, err)
			}
			var requests, receipts, effects int
			var status string
			err = pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM runtime_coding_model_requests),
				(SELECT count(*) FROM runtime_coding_model_receipts),
				(SELECT count(*) FROM runtime_execution_outbox), status
				FROM runs WHERE run_id=$1::uuid`, cp.RunID).Scan(&requests, &receipts, &effects, &status)
			if err != nil || requests != 0 || receipts != 0 || effects != 0 || status != string(run.StatusQueued) {
				t.Fatalf("cancelled admission mutated observation or business state: %d/%d/%d/%s (%v)", requests, receipts, effects, status, err)
			}
		})
	}
}
