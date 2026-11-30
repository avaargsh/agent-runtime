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
