package postgres_test

import (
	"context"
	"strings"
	"testing"
)

// A migration ledger entry cannot attest that an immutable Coding fact is
// still protected. An operator or a broken migration can disable either
// trigger while leaving the previously applied migration version intact.
func TestCodingMigrationRejectsDisabledImmutableTriggers(t *testing.T) {
	cases := []struct {
		name, ddl string
	}{
		{name: "Issue reservation update and delete", ddl: "ALTER TABLE runtime_coding_issue_requests DISABLE TRIGGER runtime_coding_issue_request_no_mutation"},
		{name: "Issue reservation truncate", ddl: "ALTER TABLE runtime_coding_issue_requests DISABLE TRIGGER runtime_coding_issue_request_no_truncate"},
		{name: "Issue receipt update and delete", ddl: "ALTER TABLE runtime_coding_issue_receipts DISABLE TRIGGER runtime_coding_issue_receipt_no_mutation"},
		{name: "Issue receipt truncate", ddl: "ALTER TABLE runtime_coding_issue_receipts DISABLE TRIGGER runtime_coding_issue_receipt_no_truncate"},
		{
			name: "model request update and delete",
			ddl:  "ALTER TABLE runtime_coding_model_requests DISABLE TRIGGER runtime_coding_model_request_no_mutation",
		},
		{
			name: "model request truncate",
			ddl:  "ALTER TABLE runtime_coding_model_requests DISABLE TRIGGER runtime_coding_model_request_no_truncate",
		},
		{
			name: "model receipt update and delete",
			ddl:  "ALTER TABLE runtime_coding_model_receipts DISABLE TRIGGER runtime_coding_model_receipt_no_mutation",
		},
		{
			name: "model receipt truncate",
			ddl:  "ALTER TABLE runtime_coding_model_receipts DISABLE TRIGGER runtime_coding_model_receipt_no_truncate",
		},
		{
			name: "checkpoint update and delete",
			ddl:  "ALTER TABLE runtime_coding_checkpoints DISABLE TRIGGER runtime_coding_checkpoint_no_mutation",
		},
		{
			name: "checkpoint truncate",
			ddl:  "ALTER TABLE runtime_coding_checkpoints DISABLE TRIGGER runtime_coding_checkpoint_no_truncate",
		},
		{
			name: "cancel request update and delete",
			ddl:  "ALTER TABLE runtime_coding_cancel_requests DISABLE TRIGGER runtime_coding_cancel_request_no_mutation",
		},
		{
			name: "cancel request truncate",
			ddl:  "ALTER TABLE runtime_coding_cancel_requests DISABLE TRIGGER runtime_coding_cancel_request_no_truncate",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pool, store := newTestStore(t)
			ctx := context.Background()
			if _, err := pool.Exec(ctx, tc.ddl); err != nil {
				t.Fatalf("disable immutable trigger: %v", err)
			}
			if err := store.Migrate(ctx); err == nil {
				t.Fatal("applied migration ledger concealed disabled Coding fact protection")
			}
		})
	}
}

// A previously applied v17-v19 ledger must not conceal weakened identity,
// uniqueness, CHECK or typed columns. These cases begin with a freshly
// migrated disposable schema and deliberately mutate one PostgreSQL catalog
// invariant at a time.
func TestCodingMigrationRejectsStructuralDrift(t *testing.T) {
	cases := []struct {
		name string
		ddl  []string
	}{
		{name: "Issue receipt missing binding FK", ddl: []string{"ALTER TABLE runtime_coding_issue_receipts DROP CONSTRAINT runtime_coding_issue_receipts_run_id_issue_digest_fkey"}},
		{name: "Issue reservation missing execution ID uniqueness", ddl: []string{"ALTER TABLE runtime_coding_issue_requests DROP CONSTRAINT runtime_coding_issue_requests_tool_execution_id_key"}},
		{
			name: "model request weakened profile CHECK",
			ddl: []string{
				"ALTER TABLE runtime_coding_model_requests DROP CONSTRAINT runtime_coding_model_requests_request_profile_check",
				"ALTER TABLE runtime_coding_model_requests ADD CONSTRAINT runtime_coding_model_requests_request_profile_check CHECK (TRUE)",
			},
		},
		{
			name: "model receipt weakened token CHECK",
			ddl: []string{
				"ALTER TABLE runtime_coding_model_receipts DROP CONSTRAINT runtime_coding_model_receipts_output_tokens_check",
				"ALTER TABLE runtime_coding_model_receipts ADD CONSTRAINT runtime_coding_model_receipts_output_tokens_check CHECK (TRUE)",
			},
		},
		{
			name: "checkpoint request digest CHECK replaced by TRUE",
			ddl: []string{
				"ALTER TABLE runtime_coding_checkpoints DROP CONSTRAINT runtime_coding_checkpoints_request_digest_check",
				"ALTER TABLE runtime_coding_checkpoints ADD CONSTRAINT runtime_coding_checkpoints_request_digest_check CHECK (TRUE)",
			},
		},
		{
			name: "checkpoint digest CHECK allows parentheses in hex class",
			ddl: []string{
				"ALTER TABLE runtime_coding_checkpoints DROP CONSTRAINT runtime_coding_checkpoints_request_digest_check",
				"ALTER TABLE runtime_coding_checkpoints ADD CONSTRAINT runtime_coding_checkpoints_request_digest_check CHECK (request_digest ~ '^sha256:[0-9a-f()]{64}$')",
			},
		},
		{
			name: "checkpoint digest CHECK allows spaces in hex class",
			ddl: []string{
				"ALTER TABLE runtime_coding_checkpoints DROP CONSTRAINT runtime_coding_checkpoints_request_digest_check",
				"ALTER TABLE runtime_coding_checkpoints ADD CONSTRAINT runtime_coding_checkpoints_request_digest_check CHECK (request_digest ~ '^sha256:[0-9a-f ]{64}$')",
			},
		},
		{
			name: "checkpoint digest CHECK includes cast text in hex class",
			ddl: []string{
				"ALTER TABLE runtime_coding_checkpoints DROP CONSTRAINT runtime_coding_checkpoints_request_digest_check",
				"ALTER TABLE runtime_coding_checkpoints ADD CONSTRAINT runtime_coding_checkpoints_request_digest_check CHECK (request_digest ~ '^sha256:[0-9a-f::text]{64}$')",
			},
		},
		{
			name: "checkpoint missing RunIntent uniqueness",
			ddl: []string{
				"ALTER TABLE runtime_coding_checkpoints DROP CONSTRAINT runtime_coding_checkpoints_run_intent_id_key",
			},
		},
		{
			name: "checkpoint missing Run Attempt FK",
			ddl: []string{
				"ALTER TABLE runtime_coding_checkpoints DROP CONSTRAINT runtime_coding_checkpoints_tenant_id_run_id_attempt_id_fkey",
			},
		},
		{
			name: "checkpoint nullable input digest",
			ddl: []string{
				"ALTER TABLE runtime_coding_checkpoints ALTER COLUMN input_digest DROP NOT NULL",
			},
		},
		{
			name: "checkpoint changed input digest type",
			ddl: []string{
				"ALTER TABLE runtime_coding_checkpoints ALTER COLUMN input_digest TYPE varchar(255)",
			},
		},
		{
			name: "checkpoint altered timestamp default",
			ddl: []string{
				"ALTER TABLE runtime_coding_checkpoints ALTER COLUMN created_at SET DEFAULT now()",
			},
		},
		{
			name: "cancel request removed Run FK",
			ddl: []string{
				"ALTER TABLE runtime_coding_cancel_requests DROP CONSTRAINT runtime_coding_cancel_requests_run_id_fkey",
			},
		},
		{
			name: "cancel request weakened UUID CHECK",
			ddl: []string{
				"ALTER TABLE runtime_coding_cancel_requests DROP CONSTRAINT runtime_coding_cancel_requests_request_id_check",
				"ALTER TABLE runtime_coding_cancel_requests ADD CONSTRAINT runtime_coding_cancel_requests_request_id_check CHECK (TRUE)",
			},
		},
		{
			name: "cancel request nullable ID",
			ddl: []string{
				"ALTER TABLE runtime_coding_cancel_requests ALTER COLUMN request_id DROP NOT NULL",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pool, store := newTestStore(t)
			ctx := context.Background()
			for _, ddl := range tc.ddl {
				if _, err := pool.Exec(ctx, ddl); err != nil {
					t.Fatalf("inject catalog drift %q: %v", ddl, err)
				}
			}
			if err := store.Migrate(ctx); err == nil {
				t.Fatal("applied Coding migration ledger concealed structural drift")
			}
		})
	}
}

// A validated FK catalog row alone is not evidence that PostgreSQL still
// executes its referential-integrity triggers on ordinary origin writes.
func TestCodingMigrationRejectsForeignKeyTriggerDrift(t *testing.T) {
	for _, tc := range []struct {
		name, table, constraint, mode string
		parent                        bool
		mask                          int
	}{
		{"checkpoint insert disabled", "runtime_coding_checkpoints", "runtime_coding_checkpoints_tenant_id_run_id_attempt_id_fkey", "DISABLE", false, 5},
		{"cancel request update replica only", "runtime_coding_cancel_requests", "runtime_coding_cancel_requests_run_id_fkey", "ENABLE REPLICA", false, 17},
		{"cancel request referenced delete disabled", "runtime_coding_cancel_requests", "runtime_coding_cancel_requests_run_id_fkey", "DISABLE", true, 9},
		{"checkpoint referenced update disabled", "runtime_coding_checkpoints", "runtime_coding_checkpoints_tenant_id_run_id_attempt_id_fkey", "DISABLE", true, 17},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool, store := newTestStore(t)
			ctx := context.Background()
			// The fixture uses a disposable schema and a privileged test
			// database role. Never disable triggers in a deployed database.
			var ddl string
			err := pool.QueryRow(ctx, `SELECT pg_catalog.format('ALTER TABLE %I.%I %s TRIGGER %I', ns.nspname, rel.relname, $5::text, tg.tgname)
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
			if err := store.Migrate(ctx); err == nil || !strings.Contains(err.Error(), "Coding key drift: "+tc.table+"."+tc.constraint) {
				t.Fatalf("expected targeted Coding FK drift rejection, got %v", err)
			}
		})
	}
}
