package postgres_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/google/uuid"
)

// A committed cancellation is a fence against a new model reservation.
// This store fixture tests persisted state, not a real provider invocation.
func TestProcess03ModelReservationAfterCommittedCancellation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prebind bool
		want    postgres.ModelObservationState
	}{
		{name: "prebind", prebind: true, want: postgres.ModelObservationUnrecorded},
		{name: "bound", want: postgres.ModelObservationUnrecorded},
		{name: "reserved_before_cancel", want: postgres.ModelObservationUnknown},
		{name: "recorded_before_cancel", want: postgres.ModelObservationRecorded},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
			if tc.prebind {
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
			var prior postgres.ModelReceipt
			wantRequests, wantReceipts := 0, 0
			if tc.want != postgres.ModelObservationUnrecorded {
				reserved, err := store.ReserveDisposableModelObservation(ctx, cp)
				if err != nil || !reserved {
					t.Fatalf("reservation before cancellation: %t (%v)", reserved, err)
				}
				wantRequests = 1
			}
			if tc.want == postgres.ModelObservationRecorded {
				prior, err = store.RecordDisposableModelReceipt(ctx, cp, strings.Repeat("a", 64), 19)
				if err != nil {
					t.Fatalf("record receipt before cancellation: %v", err)
				}
				wantReceipts = 1
			}
			if !tc.prebind {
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
			// A no-new-work fence must not erase evidence needed for reconciliation.
			assertModelObservation(t, ctx, reopened, cp, tc.want, prior)
			if tc.want == postgres.ModelObservationRecorded {
				got, err := reopened.ReadDisposableModelReceipt(ctx, cp)
				if err != nil || got != prior {
					t.Fatalf("receipt changed after cancellation: %+v (%v), want %+v", got, err, prior)
				}
			}
			var requests, receipts, effects int
			var status string
			err = pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM runtime_coding_model_requests),
				(SELECT count(*) FROM runtime_coding_model_receipts),
				(SELECT count(*) FROM runtime_execution_outbox), status
				FROM runs WHERE run_id=$1::uuid`, cp.RunID).Scan(&requests, &receipts, &effects, &status)
			if err != nil || requests != wantRequests || receipts != wantReceipts || effects != 0 || status != string(run.StatusQueued) {
				t.Fatalf("cancelled admission mutated observation or business state: %d/%d/%d/%s (%v)", requests, receipts, effects, status, err)
			}
		})
	}
}
