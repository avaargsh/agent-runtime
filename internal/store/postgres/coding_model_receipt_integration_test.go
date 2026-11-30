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

func TestDisposableModelReceipt(t *testing.T) {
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
	for _, wrong := range []run.CodingCheckpoint{
		func() run.CodingCheckpoint { v := cp; v.TenantID += "-other"; return v }(),
		func() run.CodingCheckpoint { v := cp; v.ExecutionID = uuid.NewString(); return v }(),
		func() run.CodingCheckpoint { v := cp; v.AttemptID = uuid.NewString(); return v }(),
		func() run.CodingCheckpoint { v := cp; v.TurnID = uuid.NewString(); return v }(),
		func() run.CodingCheckpoint { v := cp; v.InputDigest = "sha256:" + strings.Repeat("b", 64); return v }(),
	} {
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
	first, err := store.RecordDisposableModelReceipt(ctx, cp, digest, 19)
	if err != nil || first.OutputSHA256 != digest || first.OutputTokens != 19 || first.RecordedAt.IsZero() {
		t.Fatalf("receipt: %+v (%v)", first, err)
	}
	reopened := postgres.New(pool)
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
	var count, effects int
	var status string
	err = pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM runtime_coding_model_receipts), (SELECT count(*) FROM runtime_execution_outbox), status FROM runs WHERE run_id=$1::uuid", ref.RunID).Scan(&count, &effects, &status)
	if err != nil || count != 1 || effects != 0 || status != "QUEUED" {
		t.Fatalf("unexpected receipt/Run/effect state: %d/%d/%s (%v)", count, effects, status, err)
	}
}
