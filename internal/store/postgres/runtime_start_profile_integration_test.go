package postgres_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/store/postgres"
)

func TestRuntimeStartProfilesSeparateConcurrentClaims(t *testing.T) {
	pool, store := newTestStore(t)
	ctx := context.Background()
	req := testIntent()
	req.Input = []byte(`{"schema":"data-agent.finance-query.v1"}`)
	finance, err := store.AcceptIntentWithPrincipal(ctx, req, trustedSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	req.RunIntentID = "22222222-2222-4222-8222-222222222222"
	req.Input = []byte(`{"objective":"sre_incident_triage","service":"billing","signal":"error"}`)
	legacy, err := store.AcceptIntentWithPrincipal(ctx, req, trustedSnapshot())
	if err != nil {
		t.Fatal(err)
	}

	// Pre-v23 consumers select solely by the legacy event type. Finance
	// was admitted first, so it would otherwise be the earliest event.
	var oldPick string
	if err := pool.QueryRow(ctx, `SELECT aggregate_id::text FROM runtime_outbox
		WHERE event_type='RUN_START_REQUESTED' AND delivered_at IS NULL
		ORDER BY available_at,created_at,outbox_id LIMIT 1`).Scan(&oldPick); err != nil || oldPick != legacy.RunID {
		t.Fatalf("legacy predicate selected the wrong Run: %v", err)
	}
	type claim struct {
		lease postgres.RuntimeStartLease
		found bool
		err   error
	}
	lc, fc := make(chan claim, 1), make(chan claim, 1)
	start := make(chan struct{})
	go func() { <-start; l, f, e := store.ClaimRuntimeStart(ctx, "sre", time.Minute); lc <- claim{l, f, e} }()
	go func() {
		<-start
		l, f, e := store.ClaimFinanceRuntimeStart(ctx, "finance", time.Minute)
		fc <- claim{l, f, e}
	}()
	close(start)
	l, f := <-lc, <-fc
	if l.err != nil || !l.found || l.lease.RunID != legacy.RunID || f.err != nil || !f.found || f.lease.RunID != finance.RunID {
		t.Fatalf("cross-profile claim: legacy=%+v finance=%+v", l, f)
	}
	for _, err := range []error{
		store.AcknowledgeRuntimeStart(ctx, f.lease), store.AcknowledgeFinanceRuntimeStart(ctx, l.lease),
		store.ReleaseRuntimeStart(ctx, f.lease, time.Microsecond), store.ReleaseFinanceRuntimeStart(ctx, l.lease, time.Microsecond),
	} {
		if !errors.Is(err, postgres.ErrRuntimeStartLeaseLost) {
			t.Fatalf("wrong profile changed lease: %v", err)
		}
	}
	if err := store.ReleaseFinanceRuntimeStart(ctx, f.lease, time.Microsecond); err != nil {
		t.Fatal(err)
	}
	retry, found, err := store.ClaimFinanceRuntimeStart(ctx, "finance-recover", time.Minute)
	if err != nil || !found || retry.Attempt != 2 || retry.OutboxID != f.lease.OutboxID || retry.RunID != finance.RunID {
		t.Fatalf("finance recovery changed identity: %+v / %v", retry, err)
	}
	if err := store.AcknowledgeFinanceRuntimeStart(ctx, f.lease); !errors.Is(err, postgres.ErrRuntimeStartLeaseLost) {
		t.Fatalf("stale ACK: %v", err)
	}
	if err := store.AcknowledgeFinanceRuntimeStart(ctx, retry); err != nil {
		t.Fatal(err)
	}
	if err := store.AcknowledgeRuntimeStart(ctx, l.lease); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE runtime_outbox SET event_type='RUN_START_REQUESTED' WHERE aggregate_id=$1::uuid`, finance.RunID); err == nil {
		t.Fatal("finance profile could be changed")
	}
}

func TestRuntimeStartProfileUpgradeOnlyMovesNeverClaimedEvents(t *testing.T) {
	for _, name := range []string{"unattempted", "uncertain start"} {
		t.Run(name, func(t *testing.T) {
			pool, store := newTestStore(t)
			ctx := context.Background()
			// Re-create pre-v23 state; earlier native migrations are unchanged.
			if _, err := pool.Exec(ctx, `
				DROP TRIGGER runtime_outbox_start_profile ON runtime_outbox;
				DROP FUNCTION route_runtime_start_profile();
				DROP INDEX runtime_outbox_finance_start_claim_idx;
				DELETE FROM runtime_schema_migrations WHERE version=23;`); err != nil {
				t.Fatal(err)
			}
			req := testIntent()
			req.Input = []byte(`{"schema":"data-agent.finance-query.v1"}`)
			receipt, err := store.AcceptIntentWithPrincipal(ctx, req, trustedSnapshot())
			if err != nil {
				t.Fatal(err)
			}
			if name == "uncertain start" {
				if _, err := pool.Exec(ctx, "UPDATE runtime_outbox SET attempts=1 WHERE aggregate_id=$1::uuid", receipt.RunID); err != nil {
					t.Fatal(err)
				}
			}
			err = store.Migrate(ctx)
			if name == "uncertain start" {
				if err == nil || !strings.Contains(err.Error(), "already attempted") {
					t.Fatalf("migrated an uncertain start: %v", err)
				}
				var event string
				if err := pool.QueryRow(ctx, "SELECT event_type FROM runtime_outbox").Scan(&event); err != nil || event != "RUN_START_REQUESTED" {
					t.Fatalf("failed migration mutated evidence: %q / %v", event, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, found, err := store.ClaimRuntimeStart(ctx, "legacy", time.Minute); err != nil || found {
				t.Fatalf("backfilled event leaked: %v / %v", found, err)
			}
			lease, found, err := store.ClaimFinanceRuntimeStart(ctx, "finance", time.Minute)
			if err != nil || !found || lease.RunID != receipt.RunID || lease.Attempt != 1 {
				t.Fatalf("backfilled event changed identity: %+v / %v", lease, err)
			}
		})
	}
}

func TestRuntimeStartProfileStartupRejectsDisabledTrigger(t *testing.T) {
	pool, store := newTestStore(t)
	ctx := context.Background()
	if _, err := pool.Exec(ctx, "ALTER TABLE runtime_outbox DISABLE TRIGGER runtime_outbox_start_profile"); err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx); err == nil || !strings.Contains(err.Error(), "start profile catalog drift") {
		t.Fatalf("startup accepted disabled trigger: %v", err)
	}
}

func TestRuntimeStartProfileRejectsVersion23FromOtherLineage(t *testing.T) {
	pool, store := newTestStore(t)
	ctx := context.Background()

	// A different candidate can own version 23 without installing the finance
	// catalog. Keep the ledger entry but reconstruct that catalog shape.
	if _, err := pool.Exec(ctx, `
		DROP TRIGGER runtime_outbox_start_profile ON runtime_outbox;
		DROP FUNCTION route_runtime_start_profile();
		DROP INDEX runtime_outbox_finance_start_claim_idx;`); err != nil {
		t.Fatal(err)
	}

	req := testIntent()
	req.Input = []byte(`{"schema":"data-agent.finance-query.v1"}`)
	receipt, err := store.AcceptIntentWithPrincipal(ctx, req, trustedSnapshot())
	if err != nil {
		t.Fatal(err)
	}

	err = store.Migrate(ctx)
	if err == nil || !strings.Contains(err.Error(), "Runtime start profile catalog drift") {
		t.Fatalf("startup accepted version 23 without the finance catalog: %v", err)
	}
	var applied int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM runtime_schema_migrations WHERE version=23").Scan(&applied); err != nil || applied != 1 {
		t.Fatalf("existing migration evidence changed: count=%d err=%v", applied, err)
	}
	var event string
	if err := pool.QueryRow(ctx, "SELECT event_type FROM runtime_outbox WHERE aggregate_id=$1::uuid", receipt.RunID).Scan(&event); err != nil || event != "RUN_START_REQUESTED" {
		t.Fatalf("rejected migration altered the queued start: event=%q err=%v", event, err)
	}
}

// ACK and release must not accept a lease whose immutable admission binding
// differs from the Run or whose persisted Outbox payload has drifted.
func TestRuntimeStartProfileExactLeaseBinding(t *testing.T) {
	for _, profile := range []string{"legacy", "finance"} {
		for _, operation := range []string{"ack", "release"} {
			t.Run(profile+"/"+operation, func(t *testing.T) {
				pool, store := newTestStore(t)
				ctx := context.Background()
				req := testIntent()
				claim, ack, release := store.ClaimRuntimeStart, store.AcknowledgeRuntimeStart, store.ReleaseRuntimeStart
				if profile == "finance" {
					req.Input = []byte(`{"schema":"data-agent.finance-query.v1"}`)
					claim, ack, release = store.ClaimFinanceRuntimeStart, store.AcknowledgeFinanceRuntimeStart, store.ReleaseFinanceRuntimeStart
				}
				if _, err := store.AcceptIntentWithPrincipal(ctx, req, trustedSnapshot()); err != nil {
					t.Fatal(err)
				}
				lease, found, err := claim(ctx, "worker", time.Minute)
				if err != nil || !found {
					t.Fatalf("claim: found=%v err=%v", found, err)
				}
				mutate := func(l postgres.RuntimeStartLease) error {
					if operation == "ack" {
						return ack(ctx, l)
					}
					return release(ctx, l, time.Microsecond)
				}
				assertUnchanged := func() {
					t.Helper()
					var held bool
					if err := pool.QueryRow(ctx, `SELECT delivered_at IS NULL AND lease_owner=$2
						AND attempts=$3 AND lease_expires_at > clock_timestamp()
						AND last_error IS NULL FROM runtime_outbox WHERE outbox_id=$1::uuid`,
						lease.OutboxID, lease.Owner, lease.Attempt).Scan(&held); err != nil || !held {
						t.Fatalf("rejected operation changed the lease: held=%v err=%v", held, err)
					}
				}
				wrongIntent := lease
				wrongIntent.RunIntentID = "22222222-2222-4222-8222-222222222222"
				wrongDigest := lease
				wrongDigest.RequestDigest = "sha256:" + strings.Repeat("0", 64)
				for _, wrong := range []postgres.RuntimeStartLease{wrongIntent, wrongDigest} {
					if err := mutate(wrong); !errors.Is(err, postgres.ErrRuntimeStartLeaseLost) {
						t.Fatalf("wrong admission binding accepted: %v", err)
					}
					assertUnchanged()
				}
				setPayloadDigest := func(digest string) {
					t.Helper()
					if _, err := pool.Exec(ctx, `UPDATE runtime_outbox
						SET payload=jsonb_set(payload,'{request_digest}',to_jsonb($2::text))
						WHERE outbox_id=$1::uuid`, lease.OutboxID, digest); err != nil {
						t.Fatal(err)
					}
				}
				setPayloadDigest(wrongDigest.RequestDigest)
				if err := mutate(lease); !errors.Is(err, postgres.ErrRuntimeStartLeaseLost) {
					t.Fatalf("drifted persisted payload accepted: %v", err)
				}
				assertUnchanged()
				setPayloadDigest(lease.RequestDigest)
				if err := mutate(lease); err != nil {
					t.Fatalf("exact original binding rejected: %v", err)
				}
				if operation == "release" {
					recovered, found, err := claim(ctx, "recovery", time.Minute)
					if err != nil || !found || recovered.OutboxID != lease.OutboxID ||
						recovered.RunID != lease.RunID || recovered.RunIntentID != lease.RunIntentID ||
						recovered.RequestDigest != lease.RequestDigest || recovered.Attempt != lease.Attempt+1 {
						t.Fatalf("recovery changed original identity: %+v found=%v err=%v", recovered, found, err)
					}
					if err := ack(ctx, recovered); err != nil {
						t.Fatalf("recovery ACK: %v", err)
					}
				}
			})
		}
	}
}
