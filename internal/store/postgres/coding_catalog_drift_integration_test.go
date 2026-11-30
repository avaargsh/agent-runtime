package postgres_test

import (
	"context"
	"testing"
)

// A migration ledger entry cannot attest that an immutable Coding fact is
// still protected. An operator or a broken migration can disable either
// trigger while leaving the previously applied migration version intact.
func TestCodingMigrationRejectsDisabledImmutableTriggers(t *testing.T) {
	cases := []struct {
		name, ddl string
	}{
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
				"ALTER TABLE runtime_coding_checkpoints ADD CONSTRAINT runtime_coding_checkpoints_request_digest_check CHECK (request_digest ~ '^sha256:[0-9a-f()]{64}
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
)",
			},
		},
		{
			name: "checkpoint digest CHECK allows spaces in hex class",
			ddl: []string{
				"ALTER TABLE runtime_coding_checkpoints DROP CONSTRAINT runtime_coding_checkpoints_request_digest_check",
				"ALTER TABLE runtime_coding_checkpoints ADD CONSTRAINT runtime_coding_checkpoints_request_digest_check CHECK (request_digest ~ '^sha256:[0-9a-f ]{64}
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
)",
			},
		},
		{
			name: "checkpoint digest CHECK includes cast text in hex class",
			ddl: []string{
				"ALTER TABLE runtime_coding_checkpoints DROP CONSTRAINT runtime_coding_checkpoints_request_digest_check",
				"ALTER TABLE runtime_coding_checkpoints ADD CONSTRAINT runtime_coding_checkpoints_request_digest_check CHECK (request_digest ~ '^sha256:[0-9a-f::text]{64}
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
)",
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
