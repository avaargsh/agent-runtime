package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestMetadataAuthorityRequiresRoleBoundReadOnlyTransaction(t *testing.T) {
	pool, store := newTestStore(t)
	ctx := context.Background()
	command := testIntent()
	command.Input = metadataCheckpointInput()
	principal := trustedSnapshot()
	principal.ActorID = principal.SubjectID
	receipt, err := store.AcceptIntentWithPrincipal(ctx, command, principal)
	if err != nil {
		t.Fatal(err)
	}
	ref := run.AcceptedDecisionRef{TenantID: receipt.TenantID, RunID: receipt.RunID, WorkflowID: receipt.WorkflowID, RunIntentID: receipt.RunIntentID, RequestDigest: receipt.RequestDigest}
	cp, err := store.PrepareAcceptedMetadataDecision(ctx, ref, "11111111-2222-4333-8444-555555555555")
	if err != nil {
		t.Fatal(err)
	}
	assertUnavailable := func(reader *postgres.Store) {
		t.Helper()
		got, err := reader.GetMetadataDecisionAuthorityReadOnly(ctx, ref.TenantID, ref.RunID, cp.TurnID)
		if !errors.Is(err, run.ErrRepositoryUnavailable) || got != (run.MetadataDecisionAuthority{}) {
			t.Fatalf("unsafe role returned observation: %+v %v", got, err)
		}
	}
	assertUnavailable(store)
	schema := pool.Config().ConnConfig.RuntimeParams["search_path"]
	if schema == "" {
		schema = "public"
	}
	role := "metadata_ro_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	password := uuid.NewString()
	roleIdent := pgx.Identifier{role}.Sanitize()
	schemaIdent := pgx.Identifier{schema}.Sanitize()
	exec := func(sql string) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	exec(fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION", roleIdent, password))
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DROP OWNED BY "+roleIdent)
		_, _ = pool.Exec(context.Background(), "DROP ROLE "+roleIdent)
	})
	exec("GRANT USAGE ON SCHEMA " + schemaIdent + " TO " + roleIdent)
	var tables []string
	for _, name := range []string{"runs", "runtime_run_principal_snapshots", "runtime_run_attempts", "runtime_current_attempts", "runtime_decision_turns", "runtime_circuit_breakers"} {
		tables = append(tables, pgx.Identifier{schema, name}.Sanitize())
	}
	exec("GRANT SELECT ON TABLE " + strings.Join(tables, ",") + " TO " + roleIdent)
	cfg, err := pgxpool.ParseConfig(os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.User, cfg.ConnConfig.Password = role, password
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
	assertUnavailable(reader) // Missing checkpoint SELECT.
	checkpoints := pgx.Identifier{schema, "runtime_decision_checkpoints"}.Sanitize()
	exec("GRANT SELECT ON TABLE " + checkpoints + " TO " + roleIdent)
	assertValid := func() {
		t.Helper()
		a, err := reader.GetMetadataDecisionAuthorityReadOnly(ctx, ref.TenantID, ref.RunID, cp.TurnID)
		if err != nil || a.Validate() != nil || a.InputDigest != cp.InputDigest || a.AttemptID != cp.AttemptID {
			t.Fatalf("read-only observation: %+v %v", a, err)
		}
	}
	assertValid()
	var probe func(string)
	if directory := os.Getenv("RUNTIME_METADATA_DECISION_EXTERNAL_DIR"); directory != "" {
		expected, err := store.GetMetadataDecisionAuthority(ctx, ref.TenantID, ref.RunID, cp.TurnID)
		if err != nil {
			t.Fatal(err)
		}
		probe = metadataExternalDecisionProbe(t, directory, reader, expected)
		probe("current")
	}
	exec("GRANT UPDATE (status) ON " + tables[0] + " TO " + roleIdent)
	assertUnavailable(reader) // Column privilege, not only table grants.
	exec("REVOKE UPDATE (status) ON " + tables[0] + " FROM " + roleIdent)
	assertValid()
	exec("GRANT UPDATE ON TABLE " + checkpoints + " TO " + roleIdent)
	assertUnavailable(reader)
	exec("REVOKE UPDATE ON TABLE " + checkpoints + " FROM " + roleIdent)
	assertValid()
	exec("REVOKE SELECT ON TABLE " + checkpoints + " FROM " + roleIdent)
	assertUnavailable(reader)
	if probe != nil {
		probe("role-revoked")
		exec("GRANT SELECT ON TABLE " + checkpoints + " TO " + roleIdent)
		assertValid()
		if err := store.CancelPreparedDecision(ctx, ref, cp.ExecutionID); err != nil {
			t.Fatal(err)
		}
		probe("cancelled")
	}
}
