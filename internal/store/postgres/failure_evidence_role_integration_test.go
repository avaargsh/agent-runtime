package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestFailureEvidenceRoleRejectsLivePrivilegeDrift(t *testing.T) {
	pool, store := newTestStore(t)
	ctx := context.Background()
	if err := store.VerifyFailureEvidenceReadOnlyRole(ctx); !errors.Is(err, postgres.ErrFailureEvidenceDBRoleNotReadOnly) {
		t.Fatalf("owner accepted as reader: %v", err)
	}
	schema := pool.Config().ConnConfig.RuntimeParams["search_path"]
	if schema == "" {
		schema = "public"
	}
	role := pgx.Identifier{"failure_ro_" + strings.ReplaceAll(uuid.NewString(), "-", "")}.Sanitize()
	password := uuid.NewString()
	roleName := strings.Trim(role, "\"")
	exec := func(query string) {
		t.Helper()
		if _, err := pool.Exec(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	exec(fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION", role, password))
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DROP OWNED BY "+role)
		_, _ = pool.Exec(context.Background(), "DROP ROLE "+role)
	})
	exec("GRANT USAGE ON SCHEMA " + pgx.Identifier{schema}.Sanitize() + " TO " + role)
	qualified := func(name string) string { return pgx.Identifier{schema, name}.Sanitize() }
	for _, name := range []string{"runs", "runtime_run_principal_snapshots", "runtime_run_attempts", "runtime_decision_turns", "runtime_security_audit_events"} {
		exec("GRANT SELECT ON " + qualified(name) + " TO " + role)
	}
	foreignSchema := pgx.Identifier{"foreign_" + roleName}.Sanitize()
	foreignTable := pgx.Identifier{"foreign_" + roleName, "unrelated_business"}.Sanitize()
	exec("CREATE SCHEMA " + foreignSchema)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DROP SCHEMA "+foreignSchema+" CASCADE")
	})
	exec("CREATE TABLE " + foreignTable + " (secret text)")
	exec("GRANT USAGE ON SCHEMA " + foreignSchema + " TO " + role)
	// The underscore in the old LIKE exclusions was a wildcard. These
	// legal application schema names must never be treated as system schemas.
	lookalikeToastName := "pgXtoast_" + roleName
	lookalikeTempName := "pgXtemp_" + roleName
	lookalikeToast := pgx.Identifier{lookalikeToastName}.Sanitize()
	lookalikeTemp := pgx.Identifier{lookalikeTempName}.Sanitize()
	lookalikeTable := pgx.Identifier{lookalikeToastName, "unrelated_business"}.Sanitize()
	exec("CREATE SCHEMA " + lookalikeToast)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DROP SCHEMA "+lookalikeToast+" CASCADE")
	})
	exec("CREATE SCHEMA " + lookalikeTemp)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DROP SCHEMA "+lookalikeTemp+" CASCADE")
	})
	exec("CREATE TABLE " + lookalikeTable + " (secret text)")
	exec("GRANT USAGE ON SCHEMA " + lookalikeToast + " TO " + role)
	cfg, err := pgxpool.ParseConfig(os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.User, cfg.ConnConfig.Password = roleName, password
	if cfg.ConnConfig.RuntimeParams == nil {
		cfg.ConnConfig.RuntimeParams = make(map[string]string)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
	readerPool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(readerPool.Close)
	reader := postgres.New(readerPool)
	if err := reader.VerifyFailureEvidenceReadOnlyRole(ctx); err != nil {
		t.Fatalf("restricted reader rejected: %v", err)
	}
	for _, tc := range []struct {
		name, grant, revoke string
	}{
		{"foreign_schema_select", "GRANT SELECT ON " + foreignTable + " TO " + role, "REVOKE SELECT ON " + foreignTable + " FROM " + role},
		{"foreign_schema_column_select", "GRANT SELECT (secret) ON " + foreignTable + " TO " + role, "REVOKE SELECT (secret) ON " + foreignTable + " FROM " + role},
		{"foreign_schema_create", "GRANT CREATE ON SCHEMA " + foreignSchema + " TO " + role, "REVOKE CREATE ON SCHEMA " + foreignSchema + " FROM " + role},
		{"lookalike_toast_select", "GRANT SELECT ON " + lookalikeTable + " TO " + role, "REVOKE SELECT ON " + lookalikeTable + " FROM " + role},
		{"lookalike_toast_column_select", "GRANT SELECT (secret) ON " + lookalikeTable + " TO " + role, "REVOKE SELECT (secret) ON " + lookalikeTable + " FROM " + role},
		{"lookalike_temp_create", "GRANT CREATE ON SCHEMA " + lookalikeTemp + " TO " + role, "REVOKE CREATE ON SCHEMA " + lookalikeTemp + " FROM " + role},
		{"extra_table_select", "GRANT SELECT ON " + qualified("runtime_outbox") + " TO " + role, "REVOKE SELECT ON " + qualified("runtime_outbox") + " FROM " + role},
		{"column_update", "GRANT UPDATE (status) ON " + qualified("runs") + " TO " + role, "REVOKE UPDATE (status) ON " + qualified("runs") + " FROM " + role},
		{"audit_select_revoked", "REVOKE SELECT ON " + qualified("runtime_security_audit_events") + " FROM " + role, "GRANT SELECT ON " + qualified("runtime_security_audit_events") + " TO " + role},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec(tc.grant)
			if err := reader.VerifyFailureEvidenceReadOnlyRole(ctx); !errors.Is(err, postgres.ErrFailureEvidenceDBRoleNotReadOnly) {
				t.Fatalf("privilege drift accepted: %v", err)
			}
			exec(tc.revoke)
			if err := reader.VerifyFailureEvidenceReadOnlyRole(ctx); err != nil {
				t.Fatalf("restored reader rejected: %v", err)
			}
		})
	}
}
