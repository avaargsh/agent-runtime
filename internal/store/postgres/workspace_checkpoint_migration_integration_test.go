package postgres_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

// These tests deliberately rely on Store.Migrate instead of installing the
// unregistered test DDL. No new migration version is allocated here.
func TestWorkspaceCheckpointMigrationStartup(t *testing.T) {
	ctx := context.Background()
	ledger := func(t *testing.T, pool *pgxpool.Pool) (int, int) {
		t.Helper()
		var count, latest, previous int
		if err := pool.QueryRow(ctx, "SELECT count(*), max(version), count(*) FILTER (WHERE version BETWEEN 1 AND 23) FROM runtime_schema_migrations").Scan(&count, &latest, &previous); err != nil {
			t.Fatal(err)
		}
		if previous != 23 || latest <= 23 {
			t.Fatalf("expected existing v1-v23 plus registered Workspace migration: count=%d max=%d previous=%d", count, latest, previous)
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
