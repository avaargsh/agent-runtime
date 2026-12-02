package postgres_test

import (
	"context"
	"errors"
	"testing"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
)

func TestLookupIntentStatusWithPrincipal(t *testing.T) {
	pool, store := newTestStore(t)
	ctx := context.Background()
	command, principal := testIntent(), trustedSnapshot()
	if got, status, err := store.LookupIntentStatusWithPrincipal(ctx, command, principal); !errors.Is(err, run.ErrIntentNotFound) || got != (run.IntentReceipt{}) || status != "" {
		t.Fatalf("absent snapshot must remain uncertain: %+v %s (%v)", got, status, err)
	}
	created, err := store.AcceptIntentWithPrincipal(ctx, command, principal)
	if err != nil || !created.Created {
		t.Fatalf("accept fixture: %+v (%v)", created, err)
	}
	want := created
	want.Created = false
	assertStatus := func(status run.Status) {
		t.Helper()
		got, actual, err := postgres.New(pool).LookupIntentStatusWithPrincipal(ctx, command, principal)
		if err != nil || got != want || actual != status {
			t.Fatalf("persisted status mismatch: %+v %s (%v), want %+v %s", got, actual, err, want, status)
		}
		legacy, err := store.LookupIntentWithPrincipal(ctx, command, principal)
		if err != nil || legacy != want {
			t.Fatalf("legacy receipt changed: %+v (%v)", legacy, err)
		}
	}
	assertStatus(run.StatusQueued)
	// Seed durable lifecycle states in this isolated database; this does not
	// exercise or authorize a business transition.
	for _, status := range []run.Status{run.StatusRunning, run.StatusCancelled} {
		if _, err := pool.Exec(ctx, "UPDATE runs SET status=$1, updated_at=clock_timestamp() WHERE run_id=$2::uuid", string(status), created.RunID); err != nil {
			t.Fatal(err)
		}
		assertStatus(status)
	}
	other := command
	other.TenantID += "-other"
	if got, status, err := store.LookupIntentStatusWithPrincipal(ctx, other, principal); !errors.Is(err, run.ErrIntentNotFound) || got != (run.IntentReceipt{}) || status != "" {
		t.Fatalf("foreign tenant must not reveal status: %+v %s (%v)", got, status, err)
	}
	changed := principal
	changed.SubjectID += "-other"
	if got, status, err := store.LookupIntentStatusWithPrincipal(ctx, command, changed); !errors.Is(err, run.ErrIdempotencyConflict) || got != (run.IntentReceipt{}) || status != "" {
		t.Fatalf("principal mismatch revealed status: %+v %s (%v)", got, status, err)
	}
	var rows, outbox int
	if err := pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM runs WHERE run_id=$1::uuid), (SELECT count(*) FROM runtime_outbox WHERE aggregate_id=$1::uuid)", created.RunID).Scan(&rows, &outbox); err != nil || rows != 1 || outbox != 1 {
		t.Fatalf("read path changed fixture cardinality: %d/%d (%v)", rows, outbox, err)
	}
}
