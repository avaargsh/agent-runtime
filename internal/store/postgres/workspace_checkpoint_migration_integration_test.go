package postgres_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

// These tests deliberately rely on Store.Migrate and the registered SQL,
// never on a manually installed Workspace table.
func TestWorkspaceCheckpointMigrationStartup(t *testing.T) {
	ctx := context.Background()
	ledger := func(t *testing.T, pool *pgxpool.Pool) (int, int) {
		t.Helper()
		var count, latest, previous int
		if err := pool.QueryRow(ctx, "SELECT count(*), max(version), count(*) FILTER (WHERE version BETWEEN 1 AND 23) FROM runtime_schema_migrations").Scan(&count, &latest, &previous); err != nil {
			t.Fatal(err)
		}
		if previous != 23 || latest != 25 || count != 25 {
			t.Fatalf("expected existing v1-v23 plus registered Workspace and known-read migrations: count=%d max=%d previous=%d", count, latest, previous)
		}
		return count, latest
	}
	attest := func(t *testing.T, pool *pgxpool.Pool) {
		t.Helper()
		if err := postgres.VerifyWorkspaceCheckpointFactCatalogForTest(ctx, pool); err != nil {
			t.Fatalf("startup did not install attested Workspace checkpoint schema: %v", err)
		}
	}
	t.Run("fresh_startup_restart_preserves_fact", func(t *testing.T) {
		pool, store, receipt := runningPrincipalRun(t)
		attest(t, pool)
		count, latest := ledger(t, pool)
		turn, err := store.GetOrCreateTemporalTurn(ctx, receipt.TenantID, receipt.RunID, receipt.WorkflowID, guardAuthorityExecutionID, 1)
		if err != nil {
			t.Fatal(err)
		}
		// Synthetic metadata bytes isolate schema/restart behavior, not
		// canonical wire validation or artifact authorization.
		record := []byte("migration rehearsal metadata")
		if _, err := pool.Exec(ctx, "INSERT INTO runtime_workspace_checkpoints (turn_id, checkpoint) VALUES ($1::uuid,$2)", turn.TurnID, record); err != nil {
			t.Fatal(err)
		}
		if err := postgres.New(pool).Migrate(ctx); err != nil {
			t.Fatalf("restart migration: %v", err)
		}
		attest(t, pool)
		if afterCount, afterLatest := ledger(t, pool); afterCount != count || afterLatest != latest {
			t.Fatal("restart altered the migration ledger")
		}
		var got []byte
		if err := pool.QueryRow(ctx, "SELECT checkpoint FROM runtime_workspace_checkpoints WHERE turn_id=$1::uuid", turn.TurnID).Scan(&got); err != nil || !bytes.Equal(got, record) {
			t.Fatalf("restart failed to preserve checkpoint bytes: %v", err)
		}
	})
	for _, tc := range []struct {
		name, ddl, diagnostic string
	}{
		{"restart_rejects_disabled_trigger", "ALTER TABLE runtime_workspace_checkpoints DISABLE TRIGGER runtime_workspace_checkpoint_no_mutation", "runtime_workspace_checkpoint_no_mutation"},
		{"restart_rejects_missing_relation", "DROP TABLE runtime_workspace_checkpoints", "runtime_workspace_checkpoint_no_mutation"},
		{"restart_rejects_nullable_checkpoint", "ALTER TABLE runtime_workspace_checkpoints ALTER COLUMN checkpoint DROP NOT NULL", "Workspace checkpoint column drift"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool, _ := newTestStore(t)
			attest(t, pool)
			count, latest := ledger(t, pool)
			if _, err := pool.Exec(ctx, tc.ddl); err != nil {
				t.Fatalf("inject disposable schema drift: %v", err)
			}
			if err := postgres.New(pool).Migrate(ctx); err == nil || !strings.Contains(err.Error(), tc.diagnostic) {
				t.Fatalf("expected targeted startup drift refusal, got %v", err)
			}
			if afterCount, afterLatest := ledger(t, pool); afterCount != count || afterLatest != latest {
				t.Fatal("failed startup altered the migration ledger")
			}
		})
	}
}

// Build the actual v23 lineage from committed SQL, rather than downgrading a
// freshly migrated schema. Preserve existing Finance and legacy start leases.
func TestWorkspaceCheckpointMigrationV23Upgrade(t *testing.T) {
	pool := newTestPool(t)
	store := postgres.New(pool)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	if _, err := tx.Exec(ctx, "CREATE TABLE runtime_schema_migrations (version BIGINT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())"); err != nil {
		t.Fatal(err)
	}
	for version := 1; version <= 23; version++ {
		paths, err := filepath.Glob(fmt.Sprintf("migrations/%04d_*.up.sql", version))
		if err != nil || len(paths) != 1 {
			t.Fatalf("migration v%d paths=%v err=%v", version, paths, err)
		}
		ddl, err := os.ReadFile(paths[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, string(ddl)); err != nil {
			t.Fatalf("install v%d: %v", version, err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO runtime_schema_migrations(version) VALUES ($1)", version); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var absent bool
	if err := pool.QueryRow(ctx, "SELECT to_regclass('runtime_workspace_checkpoints') IS NULL").Scan(&absent); err != nil || !absent {
		t.Fatalf("v23 fixture already has Workspace relation: absent=%t err=%v", absent, err)
	}

	req := testIntent()
	req.Input = []byte("{\"schema\":\"data-agent.finance-query.v1\"}")
	finance, err := store.AcceptIntentWithPrincipal(ctx, req, trustedSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	req.RunIntentID = "22222222-2222-4222-8222-222222222222"
	req.Input = []byte("{\"objective\":\"sre_incident_triage\",\"service\":\"billing\",\"signal\":\"error\"}")
	legacy, err := store.AcceptIntentWithPrincipal(ctx, req, trustedSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	financeLease, found, err := store.ClaimFinanceRuntimeStart(ctx, "finance-v23", 5*time.Minute)
	if err != nil || !found || financeLease.RunID != finance.RunID || financeLease.Attempt != 1 {
		t.Fatalf("finance v23 lease: %+v %t %v", financeLease, found, err)
	}
	legacyLease, found, err := store.ClaimRuntimeStart(ctx, "legacy-v23", 5*time.Minute)
	if err != nil || !found || legacyLease.RunID != legacy.RunID || legacyLease.Attempt != 1 {
		t.Fatalf("legacy v23 lease: %+v %t %v", legacyLease, found, err)
	}

	snapshot := func() (result [4]string) {
		t.Helper()
		for i, query := range []string{
			"SELECT jsonb_agg(to_jsonb(r) ORDER BY run_id)::text FROM runs r",
			"SELECT jsonb_agg(to_jsonb(o) ORDER BY outbox_id)::text FROM runtime_outbox o",
			"SELECT jsonb_agg(to_jsonb(p) ORDER BY run_id)::text FROM runtime_run_principal_snapshots p",
			"SELECT jsonb_agg(to_jsonb(m) ORDER BY version)::text FROM runtime_schema_migrations m WHERE version <= 23",
		} {
			if err := pool.QueryRow(ctx, query).Scan(&result[i]); err != nil {
				t.Fatalf("snapshot v23 state %d: %v", i, err)
			}
		}
		return result
	}
	before := snapshot()
	var upgradedLedger string
	for pass := 0; pass < 2; pass++ {
		if err := store.Migrate(ctx); err != nil {
			t.Fatalf("upgrade/restart pass %d: %v", pass, err)
		}
		if err := postgres.VerifyWorkspaceCheckpointFactCatalogForTest(ctx, pool); err != nil {
			t.Fatalf("Workspace schema missing or invalid after upgrade: %v", err)
		}
		if snapshot() != before {
			t.Fatal("upgrade changed v23 Run, Outbox, principal or historical migration ledger")
		}
		var count, latest int
		var actualLedger string
		if err := pool.QueryRow(ctx, "SELECT count(*), max(version), jsonb_agg(to_jsonb(m) ORDER BY version)::text FROM runtime_schema_migrations m").Scan(&count, &latest, &actualLedger); err != nil || count != 25 || latest != 25 {
			t.Fatalf("expected registered Workspace and known-read migrations: count=%d max=%d err=%v", count, latest, err)
		}
		if pass == 0 {
			upgradedLedger = actualLedger
		} else if actualLedger != upgradedLedger {
			t.Fatal("restart changed applied migration ledger")
		}
	}
	// Verify original live leases still belong to the correct profile and can
	// be released by their original owners after the schema upgrade.
	if err := store.ReleaseFinanceRuntimeStart(ctx, financeLease, time.Second); err != nil {
		t.Fatalf("original finance lease lost after upgrade: %v", err)
	}
	if err := store.ReleaseRuntimeStart(ctx, legacyLease, time.Second); err != nil {
		t.Fatalf("original legacy lease lost after upgrade: %v", err)
	}
}
