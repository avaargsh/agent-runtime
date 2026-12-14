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
	"github.com/jackc/pgx/v5/pgxpool"
)

func deliveredCodingFixture(t *testing.T, ctx context.Context) (*pgxpool.Pool, *postgres.Store, run.CodingCheckpoint) {
	t.Helper()
	pool, store := newTestStore(t)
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
	if _, reserved, err := store.ReserveDisposableIssueObservation(ctx, cp); reserved || !errors.Is(err, postgres.ErrIssueObservationDenied) {
		t.Fatalf("unacknowledged start reserved tool: %t (%v)", reserved, err)
	}
	lease, found, err := store.ClaimRuntimeStart(ctx, "issue-observation-fixture", time.Minute)
	if err != nil || !found || lease.RunID != cp.RunID {
		t.Fatalf("claim fixture: %+v (%v)", lease, err)
	}
	if err := store.AcknowledgeRuntimeStart(ctx, lease); err != nil {
		t.Fatal(err)
	}
	return pool, store, cp
}

func issueObservationFixture(t *testing.T, ctx context.Context) (*pgxpool.Pool, *postgres.Store, run.CodingCheckpoint) {
	t.Helper()
	pool, store, cp := deliveredCodingFixture(t, ctx)
	if _, err := store.InspectDisposableIssueObservation(ctx, cp); !errors.Is(err, postgres.ErrIssueObservationDenied) {
		t.Fatalf("missing model receipt exposed tool: %v", err)
	}
	if ok, err := store.ReserveDisposableModelObservation(ctx, cp); !ok || err != nil {
		t.Fatalf("reserve model: %t (%v)", ok, err)
	}
	if _, _, err := store.ReserveDisposableIssueObservation(ctx, cp); !errors.Is(err, postgres.ErrIssueObservationDenied) {
		t.Fatalf("model request without receipt authorized tool: %v", err)
	}
	if _, err := store.RecordDisposableModelReceipt(ctx, cp, strings.Repeat("a", 64), 18); err != nil {
		t.Fatal(err)
	}
	return pool, store, cp
}

func TestDisposableIssueObservationDurability(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, store, cp := issueObservationFixture(t, ctx)
	// A true v21 upgrade must not manufacture execution identities or receipts.
	if _, err := pool.Exec(ctx, "DROP TABLE runtime_coding_issue_receipts; DROP TABLE runtime_coding_issue_requests; DELETE FROM runtime_schema_migrations WHERE version=22"); err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("upgrade v21: %v", err)
	}
	issue, _, err := run.DecodeDisposableIssueInput([]byte(disposableCodingIssueFixture))
	if err != nil {
		t.Fatal(err)
	}
	unrecorded := postgres.IssueObservation{State: postgres.IssueObservationUnrecorded, IssueDigest: issue.IssueSnapshotDigest}
	if got, err := store.InspectDisposableIssueObservation(ctx, cp); err != nil || got != unrecorded {
		t.Fatalf("upgrade synthesized observation: %+v (%v)", got, err)
	}
	if _, err := store.RecordDisposableIssueReceipt(ctx, cp, uuid.NewString(), issue.IssueSnapshotDigest); !errors.Is(err, postgres.ErrIssueObservationDenied) {
		t.Fatalf("receipt without reservation accepted: %v", err)
	}
	for _, wrong := range []run.CodingCheckpoint{
		func() run.CodingCheckpoint { v := cp; v.TenantID += "-other"; return v }(),
		func() run.CodingCheckpoint { v := cp; v.ExecutionID = uuid.NewString(); return v }(),
		func() run.CodingCheckpoint { v := cp; v.AttemptID = uuid.NewString(); return v }(),
		func() run.CodingCheckpoint { v := cp; v.TurnID = uuid.NewString(); return v }(),
		func() run.CodingCheckpoint { v := cp; v.PolicyRevision += "-other"; return v }(),
		func() run.CodingCheckpoint { v := cp; v.InputDigest = "sha256:" + strings.Repeat("b", 64); return v }(),
	} {
		if _, err := store.InspectDisposableIssueObservation(ctx, wrong); !errors.Is(err, postgres.ErrIssueObservationDenied) {
			t.Fatalf("wrong checkpoint exposed observation: %v", err)
		}
		if _, ok, err := store.ReserveDisposableIssueObservation(ctx, wrong); ok || !errors.Is(err, postgres.ErrIssueObservationDenied) {
			t.Fatalf("wrong checkpoint reserved: %t (%v)", ok, err)
		}
	}
	var winners atomic.Int32
	var wg sync.WaitGroup
	results := make(chan postgres.IssueObservation, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, ok, err := postgres.New(pool).ReserveDisposableIssueObservation(ctx, cp)
			if err != nil {
				t.Errorf("reserve: %v", err)
				return
			}
			if ok {
				winners.Add(1)
			}
			results <- got
		}()
	}
	wg.Wait()
	close(results)
	unknown, err := postgres.New(pool).InspectDisposableIssueObservation(ctx, cp)
	if err != nil || winners.Load() != 1 || unknown.State != postgres.IssueObservationUnknown ||
		unknown.ToolExecutionID == "" || unknown.IssueDigest != issue.IssueSnapshotDigest || unknown.ReservedAt.IsZero() || !unknown.RecordedAt.IsZero() {
		t.Fatalf("invalid concurrent reservation: wins=%d %+v (%v)", winners.Load(), unknown, err)
	}
	for got := range results {
		if got != unknown {
			t.Fatalf("reservation readback changed: %+v != %+v", got, unknown)
		}
	}
	if got, ok, err := postgres.New(pool).ReserveDisposableIssueObservation(ctx, cp); err != nil || ok || got != unknown {
		t.Fatalf("UNKNOWN was reclaimed: %+v %t (%v)", got, ok, err)
	}
	wrongDigest := "sha256:" + strings.Repeat("f", 64)
	for _, selectors := range [][2]string{{uuid.NewString(), unknown.IssueDigest}, {unknown.ToolExecutionID, wrongDigest}} {
		if _, err := store.RecordDisposableIssueReceipt(ctx, cp, selectors[0], selectors[1]); !errors.Is(err, postgres.ErrIssueObservationDenied) {
			t.Fatalf("mismatched observation accepted: %v", err)
		}
	}
	if _, err := pool.Exec(ctx, "INSERT INTO runtime_coding_issue_receipts(run_id,issue_digest) VALUES ($1,$2)", cp.RunID, wrongDigest); err == nil {
		t.Fatal("database accepted receipt differing from reservation")
	}
	recorded, err := store.RecordDisposableIssueReceipt(ctx, cp, unknown.ToolExecutionID, unknown.IssueDigest)
	if err != nil || recorded.State != postgres.IssueObservationRecorded || recorded.ToolExecutionID != unknown.ToolExecutionID ||
		recorded.IssueDigest != unknown.IssueDigest || !recorded.ReservedAt.Equal(unknown.ReservedAt) || recorded.RecordedAt.IsZero() {
		t.Fatalf("invalid recorded receipt: %+v (%v)", recorded, err)
	}
	observer := postgres.New(pool)
	if got, err := observer.InspectDisposableIssueObservation(ctx, cp); err != nil || got != recorded {
		t.Fatalf("receipt did not survive reopen: %+v (%v)", got, err)
	}
	if got, ok, err := observer.ReserveDisposableIssueObservation(ctx, cp); err != nil || ok || got != recorded {
		t.Fatalf("recorded tool was reclaimed: %+v %t (%v)", got, ok, err)
	}
	if got, err := observer.RecordDisposableIssueReceipt(ctx, cp, unknown.ToolExecutionID, unknown.IssueDigest); err != nil || got != recorded {
		t.Fatalf("exact replay changed receipt: %+v (%v)", got, err)
	}
	wrong := cp
	wrong.TenantID += "-other"
	if _, err := observer.RecordDisposableIssueReceipt(ctx, wrong, unknown.ToolExecutionID, unknown.IssueDigest); !errors.Is(err, postgres.ErrIssueObservationDenied) {
		t.Fatalf("cross-tenant receipt replay accepted: %v", err)
	}
	for _, table := range []string{"runtime_coding_issue_requests", "runtime_coding_issue_receipts"} {
		for _, sql := range []string{"UPDATE " + table + " SET issue_digest=issue_digest", "DELETE FROM " + table, "TRUNCATE " + table + " CASCADE"} {
			if _, err := pool.Exec(ctx, sql); err == nil {
				t.Fatalf("immutable observation accepted %s", sql)
			}
		}
	}
	var requests, receipts, effects int
	var status string
	if err := pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM runtime_coding_issue_requests), (SELECT count(*) FROM runtime_coding_issue_receipts), (SELECT count(*) FROM runtime_execution_outbox), status FROM runs WHERE run_id=$1::uuid", cp.RunID).Scan(&requests, &receipts, &effects, &status); err != nil || requests != 1 || receipts != 1 || effects != 0 || status != "QUEUED" {
		t.Fatalf("unexpected counts: %d/%d/%d/%s (%v)", requests, receipts, effects, status, err)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("reattest v22: %v", err)
	}
}

func TestDisposableIssueObservationCancellation(t *testing.T) {
	for _, reserveFirst := range []bool{false, true} {
		name := "before_reservation"
		if reserveFirst {
			name = "before_receipt"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_, store, cp := issueObservationFixture(t, ctx)
			before, err := store.InspectDisposableIssueObservation(ctx, cp)
			if err != nil {
				t.Fatal(err)
			}
			if reserveFirst {
				var won bool
				before, won, err = store.ReserveDisposableIssueObservation(ctx, cp)
				if err != nil || !won {
					t.Fatalf("reserve: %t (%v)", won, err)
				}
			}
			if _, err := store.RecordCodingCancelRequest(ctx, cp.AcceptedCodingRef, cp.ExecutionID, uuid.NewString()); err != nil {
				t.Fatal(err)
			}
			if _, ok, err := store.ReserveDisposableIssueObservation(ctx, cp); ok || !errors.Is(err, postgres.ErrIssueObservationDenied) {
				t.Fatalf("cancelled tool reserved: %t (%v)", ok, err)
			}
			if reserveFirst {
				if _, err := store.RecordDisposableIssueReceipt(ctx, cp, before.ToolExecutionID, before.IssueDigest); !errors.Is(err, postgres.ErrIssueObservationDenied) {
					t.Fatalf("cancelled tool recorded: %v", err)
				}
			}
			if got, err := store.InspectDisposableIssueObservation(ctx, cp); err != nil || got != before {
				t.Fatalf("cancellation rewrote observation: %+v (%v)", got, err)
			}
		})
	}
}

func TestDisposableIssueObservationBreakerFencesReceipt(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, store, cp := issueObservationFixture(t, ctx)
	before, won, err := store.ReserveDisposableIssueObservation(ctx, cp)
	if err != nil || !won {
		t.Fatalf("reserve: %t (%v)", won, err)
	}
	current, err := store.GetRunBreaker(ctx, cp.TenantID, cp.RunID)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := current.Trip("UNAUTHORIZED_EGRESS", "fixture-revocation", current.UpdatedAt.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CompareAndSwapBreaker(ctx, current.Version, opened); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := store.ReserveDisposableIssueObservation(ctx, cp); ok || !errors.Is(err, postgres.ErrIssueObservationDenied) {
		t.Fatalf("open breaker reserved: %t (%v)", ok, err)
	}
	if _, err := store.RecordDisposableIssueReceipt(ctx, cp, before.ToolExecutionID, before.IssueDigest); !errors.Is(err, postgres.ErrIssueObservationDenied) {
		t.Fatalf("open breaker recorded: %v", err)
	}
	if got, err := store.InspectDisposableIssueObservation(ctx, cp); err != nil || got != before {
		t.Fatalf("breaker rewrote observation: %+v (%v)", got, err)
	}
}
