package postgres_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/avaargsh/agent-runtime/internal/store/postgres"
)

// This rehearsal is intentionally outside the migration ledger. It tests
// the existing immutable fact attestor against the proposed Workspace DDL.
func TestWorkspaceCheckpointCatalogCandidate(t *testing.T) {
	ddl, err := os.ReadFile("testdata/workspace_checkpoint_schema_candidate.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		drift string
	}{
		{"intact", ""},
		{"mutation_disabled", "ALTER TABLE runtime_workspace_checkpoints DISABLE TRIGGER runtime_workspace_checkpoint_no_mutation"},
		{"truncate_disabled", "ALTER TABLE runtime_workspace_checkpoints DISABLE TRIGGER runtime_workspace_checkpoint_no_truncate"},
		{"mutation_replica_only", "ALTER TABLE runtime_workspace_checkpoints ENABLE REPLICA TRIGGER runtime_workspace_checkpoint_no_mutation"},
		{"truncate_origin_only", "ALTER TABLE runtime_workspace_checkpoints ENABLE TRIGGER runtime_workspace_checkpoint_no_truncate"},
		{"mutation_dropped", "DROP TRIGGER runtime_workspace_checkpoint_no_mutation ON runtime_workspace_checkpoints"},
		{"function_replaced", "CREATE OR REPLACE FUNCTION reject_runtime_decision_checkpoint_mutation() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NULL; END;'"},
		{"column_nullable", "ALTER TABLE runtime_workspace_checkpoints ALTER COLUMN checkpoint DROP NOT NULL"},
		{"column_wrong_type", "ALTER TABLE runtime_workspace_checkpoints ALTER COLUMN checkpoint TYPE text USING encode(checkpoint, 'hex')"},
		{"column_default", "ALTER TABLE runtime_workspace_checkpoints ALTER COLUMN checkpoint SET DEFAULT decode('00', 'hex')"},
		{"column_extra", "ALTER TABLE runtime_workspace_checkpoints ADD COLUMN extra text"},
		{"check_weakened", "ALTER TABLE runtime_workspace_checkpoints DROP CONSTRAINT runtime_workspace_checkpoints_checkpoint_check, ADD CONSTRAINT runtime_workspace_checkpoints_checkpoint_check CHECK (TRUE)"},
		{"primary_key_missing", "ALTER TABLE runtime_workspace_checkpoints DROP CONSTRAINT runtime_workspace_checkpoints_pkey"},
		{"foreign_key_missing", "ALTER TABLE runtime_workspace_checkpoints DROP CONSTRAINT runtime_workspace_checkpoints_turn_id_fkey"},
		{"foreign_key_cascade", "ALTER TABLE runtime_workspace_checkpoints DROP CONSTRAINT runtime_workspace_checkpoints_turn_id_fkey, ADD CONSTRAINT runtime_workspace_checkpoints_turn_id_fkey FOREIGN KEY (turn_id) REFERENCES runtime_decision_turns(turn_id) ON DELETE CASCADE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool, _ := newTestStore(t)
			ctx := context.Background()
			var before, after int
			if err := pool.QueryRow(ctx, "SELECT max(version) FROM runtime_schema_migrations").Scan(&before); err != nil {
				t.Fatal(err)
			}
			if err := postgres.VerifyWorkspaceCheckpointFactCatalogForTest(ctx, pool); err == nil {
				t.Fatal("missing relation was accepted")
			}
			if _, err := pool.Exec(ctx, string(ddl)); err != nil {
				t.Fatalf("install candidate in isolated schema: %v", err)
			}
			if err := postgres.VerifyWorkspaceCheckpointFactCatalogForTest(ctx, pool); err != nil {
				t.Fatalf("intact candidate denied: %v", err)
			}
			if tc.drift != "" {
				if _, err := pool.Exec(ctx, tc.drift); err != nil {
					t.Fatalf("inject catalog drift: %v", err)
				}
				if err := postgres.VerifyWorkspaceCheckpointFactCatalogForTest(ctx, pool); err == nil {
					t.Fatal("Workspace checkpoint catalog drift was accepted")
				}
			}
			if err := pool.QueryRow(ctx, "SELECT max(version) FROM runtime_schema_migrations").Scan(&after); err != nil || before != after {
				t.Fatalf("rehearsal changed migration ledger: %d -> %d (%v)", before, after, err)
			}
		})
	}
}

// Validated foreign keys are not sufficient if their internal triggers drift.
func TestWorkspaceCheckpointCatalogRejectsForeignKeyTriggerDrift(t *testing.T) {
	for _, tc := range []struct {
		name, table, constraint, mode string
		parent                        bool
		mask                          int
	}{
		{"child_insert_disabled", "runtime_workspace_checkpoints", "runtime_workspace_checkpoints_turn_id_fkey", "DISABLE", false, 5},
		{"child_update_replica_only", "runtime_workspace_checkpoints", "runtime_workspace_checkpoints_turn_id_fkey", "ENABLE REPLICA", false, 17},
		{"parent_delete_disabled", "runtime_workspace_checkpoints", "runtime_workspace_checkpoints_turn_id_fkey", "DISABLE", true, 9},
		{"parent_update_disabled", "runtime_workspace_checkpoints", "runtime_workspace_checkpoints_turn_id_fkey", "DISABLE", true, 17},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool, _ := newTestStore(t)
			ctx := context.Background()
			candidate, err := os.ReadFile("testdata/workspace_checkpoint_schema_candidate.sql")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Exec(ctx, string(candidate)); err != nil {
				t.Fatal(err)
			}
			if err := postgres.VerifyWorkspaceCheckpointFactCatalogForTest(ctx, pool); err != nil {
				t.Fatalf("intact catalog rejected: %v", err)
			}
			// The fixture uses a disposable schema and a privileged test
			// database role. Never disable triggers in a deployed database.
			var ddl string
			err = pool.QueryRow(ctx, `SELECT pg_catalog.format('ALTER TABLE %I.%I %s TRIGGER %I', ns.nspname, rel.relname, $5::text, tg.tgname)
				FROM pg_catalog.pg_constraint c
				JOIN pg_catalog.pg_trigger tg ON tg.tgconstraint=c.oid
				JOIN pg_catalog.pg_class rel ON rel.oid=tg.tgrelid
				JOIN pg_catalog.pg_namespace ns ON ns.oid=rel.relnamespace
				WHERE c.conrelid=pg_catalog.to_regclass(pg_catalog.format('%I.%I',current_schema(),$1::text))
				  AND c.conname=$2 AND c.contype='f' AND c.convalidated
				  AND tg.tgisinternal AND tg.tgtype=$3
				  AND tg.tgrelid=CASE WHEN $4::boolean THEN c.confrelid ELSE c.conrelid END`,
				tc.table, tc.constraint, tc.mask, tc.parent, tc.mode).Scan(&ddl)
			if err != nil {
				t.Fatalf("locate FK trigger: %v", err)
			}
			if _, err := pool.Exec(ctx, ddl); err != nil {
				t.Fatalf("inject FK trigger drift: %v", err)
			}
			if err := postgres.VerifyWorkspaceCheckpointFactCatalogForTest(ctx, pool); err == nil || !strings.Contains(err.Error(), "Workspace checkpoint key drift: "+tc.table+"."+tc.constraint) {
				t.Fatalf("expected targeted Workspace FK drift rejection, got %v", err)
			}
		})
	}
}
