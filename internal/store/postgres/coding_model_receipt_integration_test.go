package postgres_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/google/uuid"
)

func TestDisposableModelReceipt(t *testing.T) {
	t.Run("reserved", func(t *testing.T) { testDisposableModelReceipt(t, false) })
	t.Run("legacy_v20", func(t *testing.T) { testDisposableModelReceipt(t, true) })
}

func testDisposableModelReceipt(t *testing.T, legacy bool) {
	t.Helper()
	pool, store := newTestStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := testIntent()
	cmd.Input = []byte(disposableCodingIssueFixture)
	accepted, err := store.AcceptIntentWithPrincipal(ctx, cmd, trustedSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	ref := run.AcceptedCodingRef{TenantID: accepted.TenantID, RunID: accepted.RunID, WorkflowID: accepted.WorkflowID,
		RunIntentID: accepted.RunIntentID, RequestDigest: accepted.RequestDigest}
	cp, err := store.PrepareDisposableCoding(ctx, ref, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("a", 64)
	if _, err := store.InspectDisposableModelObservation(ctx, cp); !errors.Is(err, postgres.ErrModelReceiptDenied) {
		t.Fatalf("unverified start exposed observation: %v", err)
	}
	if _, err := store.ReadDisposableModelReceipt(ctx, cp); !errors.Is(err, postgres.ErrModelReceiptDenied) {
		t.Fatalf("unverified start must not report receipt absence: %v", err)
	}
	if _, err := store.RecordDisposableModelReceipt(ctx, cp, digest, 19); !errors.Is(err, postgres.ErrModelReceiptDenied) {
		t.Fatalf("missing delivered start: %v", err)
	}
	// Store integration fixture only: seed the acknowledged lease using the
	// store contract, not a real Temporal or model invocation.
	lease, found, err := store.ClaimRuntimeStart(ctx, "model-receipt-fixture", time.Minute)
	if err != nil || !found || lease.RunID != ref.RunID {
		t.Fatalf("claim fixture: %+v (%v)", lease, err)
	}
	if err := store.AcknowledgeRuntimeStart(ctx, lease); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReadDisposableModelReceipt(ctx, cp); !errors.Is(err, postgres.ErrModelReceiptAbsent) {
		t.Fatalf("exact binding without receipt must report absence: %v", err)
	}
	assertModelObservation(t, ctx, store, cp, postgres.ModelObservationUnrecorded, postgres.ModelReceipt{})
	for _, wrong := range []run.CodingCheckpoint{
		func() run.CodingCheckpoint { v := cp; v.TenantID += "-other"; return v }(),
		func() run.CodingCheckpoint { v := cp; v.ExecutionID = uuid.NewString(); return v }(),
		func() run.CodingCheckpoint { v := cp; v.AttemptID = uuid.NewString(); return v }(),
		func() run.CodingCheckpoint { v := cp; v.TurnID = uuid.NewString(); return v }(),
		func() run.CodingCheckpoint { v := cp; v.InputDigest = "sha256:" + strings.Repeat("b", 64); return v }(),
	} {
		if _, err := store.InspectDisposableModelObservation(ctx, wrong); !errors.Is(err, postgres.ErrModelReceiptDenied) {
			t.Fatalf("wrong checkpoint exposed observation: %v", err)
		}
		if _, err := store.ReadDisposableModelReceipt(ctx, wrong); !errors.Is(err, postgres.ErrModelReceiptDenied) {
			t.Fatalf("wrong checkpoint must not report absence: %v", err)
		}
		if _, err := store.RecordDisposableModelReceipt(ctx, wrong, digest, 19); !errors.Is(err, postgres.ErrModelReceiptDenied) {
			t.Fatalf("wrong checkpoint accepted: %v", err)
		}
	}
	if _, err := store.RecordDisposableModelReceipt(ctx, cp, digest, 25); !errors.Is(err, postgres.ErrModelReceiptDenied) {
		t.Fatalf("out-of-budget receipt accepted: %v", err)
	}
	if _, err := store.RecordDisposableModelReceipt(ctx, cp, digest, 19); !errors.Is(err, postgres.ErrModelReceiptDenied) {
		t.Fatalf("new receipt without reservation accepted: %v", err)
	}
	var first postgres.ModelReceipt
	if legacy {
		// Recreate a v20 schema and seed an existing observation using the
		// old storage contract. Upgrade must not invent a v21 reservation.
		if _, err := pool.Exec(ctx, "DROP TABLE runtime_coding_issue_receipts; DROP TABLE runtime_coding_issue_requests; DROP TABLE runtime_coding_model_requests; DELETE FROM runtime_schema_migrations WHERE version IN (21,22)"); err != nil {
			t.Fatal(err)
		}
		first.OutputSHA256, first.OutputTokens = digest, 19
		if err := pool.QueryRow(ctx, "INSERT INTO runtime_coding_model_receipts (run_id, output_sha256, output_tokens) VALUES ($1::uuid,$2,$3) RETURNING recorded_at", cp.RunID, digest, 19).Scan(&first.RecordedAt); err != nil {
			t.Fatal(err)
		}
		if err := store.Migrate(ctx); err != nil {
			t.Fatalf("upgrade v20 receipt: %v", err)
		}
	} else {
		reserved, err := store.ReserveDisposableModelObservation(ctx, cp)
		if err != nil || !reserved {
			t.Fatalf("reserve observation: %t (%v)", reserved, err)
		}
		assertModelObservation(t, ctx, store, cp, postgres.ModelObservationUnknown, postgres.ModelReceipt{})
		first, err = store.RecordDisposableModelReceipt(ctx, cp, digest, 19)
		if err != nil {
			t.Fatal(err)
		}
	}
	if first.OutputSHA256 != digest || first.OutputTokens != 19 || first.RecordedAt.IsZero() {
		t.Fatalf("invalid receipt: %+v", first)
	}
	reopened := postgres.New(pool)
	wantState := postgres.ModelObservationRecorded
	if legacy {
		wantState = postgres.ModelObservationLegacyRecorded
	}
	assertModelObservation(t, ctx, reopened, cp, wantState, first)
	if reserved, err := reopened.ReserveDisposableModelObservation(ctx, cp); err != nil || reserved {
		t.Fatalf("existing receipt must block a new reservation: %t (%v)", reserved, err)
	}
	got, err := reopened.ReadDisposableModelReceipt(ctx, cp)
	if err != nil || got != first {
		t.Fatalf("reopened receipt: %+v (%v)", got, err)
	}
	replay, err := reopened.RecordDisposableModelReceipt(ctx, cp, digest, 19)
	if err != nil || replay != first {
		t.Fatalf("replay changed receipt: %+v (%v)", replay, err)
	}
	if _, err := reopened.RecordDisposableModelReceipt(ctx, cp, strings.Repeat("b", 64), 19); !errors.Is(err, postgres.ErrModelReceiptDenied) {
		t.Fatalf("conflicting receipt accepted: %v", err)
	}
	if _, err := pool.Exec(ctx, "UPDATE runtime_coding_model_receipts SET output_tokens=output_tokens"); err == nil {
		t.Fatal("receipt mutation allowed")
	}
	var count, requests, effects int
	var status string
	wantRequests := 1
	if legacy {
		wantRequests = 0
	}
	err = pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM runtime_coding_model_receipts), (SELECT count(*) FROM runtime_coding_model_requests), (SELECT count(*) FROM runtime_execution_outbox), status FROM runs WHERE run_id=$1::uuid", ref.RunID).
		Scan(&count, &requests, &effects, &status)
	if err != nil || count != 1 || requests != wantRequests || effects != 0 || status != "QUEUED" {
		t.Fatalf("unexpected receipt/request/effect/Run state: %d/%d/%d/%s (%v)", count, requests, effects, status, err)
	}
}

func assertModelObservation(t *testing.T, ctx context.Context, store *postgres.Store, cp run.CodingCheckpoint, state postgres.ModelObservationState, receipt postgres.ModelReceipt) {
	t.Helper()
	got, err := store.InspectDisposableModelObservation(ctx, cp)
	if err != nil || got.State != state || got.Receipt != receipt {
		t.Fatalf("observation: %+v (%v), want %s / %+v", got, err, state, receipt)
	}
}

func TestDisposableModelObservationReservation(t *testing.T) {
	pool, store := newTestStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := testIntent()
	cmd.Input = []byte(disposableCodingIssueFixture)
	accepted, err := store.AcceptIntentWithPrincipal(ctx, cmd, trustedSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	cp, err := store.PrepareDisposableCoding(ctx, run.AcceptedCodingRef{
		TenantID: accepted.TenantID, RunID: accepted.RunID, WorkflowID: accepted.WorkflowID,
		RunIntentID: accepted.RunIntentID, RequestDigest: accepted.RequestDigest,
	}, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	if reserved, err := store.ReserveDisposableModelObservation(ctx, cp); reserved || !errors.Is(err, postgres.ErrModelReceiptDenied) {
		t.Fatalf("unverified start reserved: %t (%v)", reserved, err)
	}
	lease, found, err := store.ClaimRuntimeStart(ctx, "model-reservation-fixture", time.Minute)
	if err != nil || !found || lease.RunID != cp.RunID {
		t.Fatalf("claim fixture: %+v (%v)", lease, err)
	}
	if err := store.AcknowledgeRuntimeStart(ctx, lease); err != nil {
		t.Fatal(err)
	}
	wrong := cp
	wrong.TurnID = uuid.NewString()
	if reserved, err := store.ReserveDisposableModelObservation(ctx, wrong); reserved || !errors.Is(err, postgres.ErrModelReceiptDenied) {
		t.Fatalf("wrong binding reserved: %t (%v)", reserved, err)
	}
	var granted atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			reserved, err := postgres.New(pool).ReserveDisposableModelObservation(ctx, cp)
			if err != nil {
				t.Errorf("concurrent reservation: %v", err)
				return
			}
			if reserved {
				granted.Add(1)
			}
		}()
	}
	wg.Wait()
	if granted.Load() != 1 {
		t.Fatalf("expected exactly one new reservation, got %d", granted.Load())
	}
	if reserved, err := postgres.New(pool).ReserveDisposableModelObservation(ctx, cp); err != nil || reserved {
		t.Fatalf("reopened reservation must not grant again: %t (%v)", reserved, err)
	}
	if _, err := store.ReadDisposableModelReceipt(ctx, cp); !errors.Is(err, postgres.ErrModelReceiptAbsent) {
		t.Fatalf("reservation alone must not create a receipt: %v", err)
	}
	assertModelObservation(t, ctx, postgres.New(pool), cp, postgres.ModelObservationUnknown, postgres.ModelReceipt{})
	for _, statement := range []string{
		"UPDATE runtime_coding_model_requests SET request_profile=request_profile",
		"DELETE FROM runtime_coding_model_requests",
		"TRUNCATE runtime_coding_model_requests",
	} {
		if _, err := pool.Exec(ctx, statement); err == nil {
			t.Fatalf("immutable reservation accepted mutation: %s", statement)
		}
	}
	var requests, receipts, effects int
	var state string
	err = pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM runtime_coding_model_requests), (SELECT count(*) FROM runtime_coding_model_receipts), (SELECT count(*) FROM runtime_execution_outbox), status FROM runs WHERE run_id=$1::uuid", cp.RunID).
		Scan(&requests, &receipts, &effects, &state)
	if err != nil || requests != 1 || receipts != 0 || effects != 0 || state != "QUEUED" {
		t.Fatalf("reservation changed outcome: %d/%d/%d/%s (%v)", requests, receipts, effects, state, err)
	}
}
