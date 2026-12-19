package postgres_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
)

// Exercise the existing immutable Run input and outbox, not a metadata
// authority or provider dispatch. The principal is a synthetic test fixture.
func TestMetadataIntentPersistenceAndReplay(t *testing.T) {
	pool, store := newTestStore(t)
	ctx := context.Background()
	req := testIntent()
	req.Input = []byte(`{"objective":"datahub_lineage_capture","scope":{"resource_ref":"datahub-source.` + strings.Repeat("a", 64) + `","arguments":{"dataset_urn":"urn:li:dataset:(finance.销售)","snapshot_digest":"sha256:` + strings.Repeat("b", 64) + `","candidate_digest":"sha256:` + strings.Repeat("c", 64) + `","enrollment_digest":"sha256:` + strings.Repeat("d", 64) + `"}}}`)
	want, err := run.DigestMetadataDecisionInput(req.Input)
	if err != nil {
		t.Fatal(err)
	}
	bad := req
	bad.Input = []byte(strings.Replace(string(req.Input), `"dataset_urn":`, `"dataset_urn":"urn:li:dataset:(other)","dataset_urn":`, 1))
	if _, err := store.AcceptIntentWithPrincipal(ctx, bad, trustedSnapshot()); !errors.Is(err, run.ErrInvalidRequest) {
		t.Fatalf("ambiguous raw input accepted: %v", err)
	}
	assertCounts := func(want int) {
		t.Helper()
		for _, query := range []string{"SELECT count(*) FROM runs", "SELECT count(*) FROM runtime_outbox"} {
			var count int
			if err := pool.QueryRow(ctx, query).Scan(&count); err != nil || count != want {
				t.Fatalf("%s: got %d, want %d: %v", query, count, want, err)
			}
		}
	}
	assertCounts(0)
	first, err := store.AcceptIntentWithPrincipal(ctx, req, trustedSnapshot())
	if err != nil || !first.Created {
		t.Fatalf("initial acceptance: %+v %v", first, err)
	}
	var persisted string
	if err := pool.QueryRow(ctx, "SELECT input::text FROM runs WHERE run_id=$1::uuid AND tenant_id=$2", first.RunID, req.TenantID).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	got, err := run.DigestMetadataDecisionInput([]byte(persisted))
	if err != nil || got != want {
		t.Fatalf("persisted JSONB changed metadata commitment: %v", err)
	}
	restarted := postgres.New(pool)
	replay := req
	replay.Input = []byte(persisted)
	second, err := restarted.AcceptIntentWithPrincipal(ctx, replay, trustedSnapshot())
	if err != nil || second.Created || second.RunID != first.RunID || second.WorkflowID != first.WorkflowID {
		t.Fatalf("canonical replay changed identity: %+v %v", second, err)
	}
	if _, err := restarted.AcceptIntentWithPrincipal(ctx, bad, trustedSnapshot()); !errors.Is(err, run.ErrInvalidRequest) {
		t.Fatalf("ambiguous replay accepted: %v", err)
	}
	changed := req
	changed.Input = []byte(strings.Replace(string(req.Input), "finance.销售", "finance.costs", 1))
	if _, err := restarted.AcceptIntentWithPrincipal(ctx, changed, trustedSnapshot()); !errors.Is(err, run.ErrIdempotencyConflict) {
		t.Fatalf("changed metadata replay accepted: %v", err)
	}
	assertCounts(1)
}
