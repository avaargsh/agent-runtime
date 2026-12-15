package postgres_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/avaargsh/agent-runtime/internal/contextdata"
	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/securitycontext"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Exercise real Store-owned transactions as a restricted LOGIN role.
// UPDATE on one column of each lock relation is required by PostgreSQL row
// locks and also permits real DML on that column; this is a rehearsal of
// required privileges, not a production least-privilege deployment design.
func TestWorkspaceCheckpointStoreRole(t *testing.T) {
	pool, store := newTestStore(t)
	ctx := context.Background()
	command := testIntent()
	command.Input = []byte(`{"objective":"sre_incident_triage","service":"payments","signal":"latency"}`)
	principal := trustedSnapshot()
	receipt, err := store.AcceptIntentWithPrincipal(ctx, command, principal)
	if err != nil {
		t.Fatal(err)
	}
	ref := run.AcceptedDecisionRef{TenantID: receipt.TenantID, RunID: receipt.RunID, WorkflowID: receipt.WorkflowID,
		RunIntentID: receipt.RunIntentID, RequestDigest: receipt.RequestDigest}
	prepared, err := store.PrepareAcceptedDecision(ctx, ref, "11111111-2222-4333-8444-555555555555")
	if err != nil {
		t.Fatal(err)
	}
	security, err := securitycontext.New(securitycontext.Claims{
		TenantID: receipt.TenantID, SubjectID: principal.SubjectID, ActorID: principal.ActorID,
		AgentID: command.AgentID, AgentReleaseID: command.AgentReleaseID, SessionID: command.SessionID,
		RunID: receipt.RunID, RunAttemptID: prepared.AttemptID, TurnID: prepared.TurnID, PolicyRevision: principal.PolicyRevision,
	})
	if err != nil {
		t.Fatal(err)
	}
	scope := contextdata.WorkspaceCheckpointScope{Security: security, RunIntentID: receipt.RunIntentID}
	raw := []byte("untrusted workspace data")
	expected := contextdata.ExpectedWorkspaceArtifact{
		TenantID: receipt.TenantID, WorkspaceID: "workspace-test", RunIntentID: receipt.RunIntentID,
		ManifestRevision: 1, ManifestDigest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("fixture manifest"))),
		Path: "reports/data.txt", AssetDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(raw)), SizeBytes: int64(len(raw)),
	}
	asset := fmt.Sprintf(`{"path":%q,"digest":%q,"size_bytes":%d}`, expected.Path, expected.AssetDigest, expected.SizeBytes)
	reference := []byte(fmt.Sprintf(`{"source":"workspace.artifact","trust_level":"untrusted","instruction_authority":"none","tenant_id":%q,"workspace_id":%q,"run_intent_id":%q,"manifest_revision":1,"manifest_digest":%q,"asset":%s}`, expected.TenantID, expected.WorkspaceID, expected.RunIntentID, expected.ManifestDigest, asset))
	inline := []byte(fmt.Sprintf(`{"source":"workspace.file","trust_level":"untrusted","instruction_authority":"none","tenant_id":%q,"workspace_id":%q,"manifest_revision":1,"manifest_digest":%q,"asset":%s,"content":%q}`, expected.TenantID, expected.WorkspaceID, expected.ManifestDigest, asset, base64.StdEncoding.EncodeToString(raw)))
	record, err := contextdata.BuildWorkspaceCheckpoint(scope, expected, reference, inline)
	if err != nil {
		t.Fatal(err)
	}
	if err := contextdata.ValidateWorkspaceCheckpointRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := postgres.VerifyWorkspaceCheckpointFactCatalogForTest(ctx, pool); err != nil {
		t.Fatalf("registered schema failed catalog attestation before Store rehearsal: %v", err)
	}
	schema := pool.Config().ConnConfig.RuntimeParams["search_path"]
	role := "ws_store_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	password := uuid.NewString()
	ident := pgx.Identifier{role}.Sanitize()
	qualified := func(table string) string { return pgx.Identifier{schema, table}.Sanitize() }
	exec := func(sql string) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Fatalf("role fixture: %v", err)
		}
	}
	exec(fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS", ident, password))
	t.Cleanup(func() {
		for _, sql := range []string{"DROP OWNED BY " + ident, "DROP ROLE " + ident} {
			if _, err := pool.Exec(context.Background(), sql); err != nil {
				t.Error(err)
			}
		}
	})
	exec("GRANT USAGE ON SCHEMA " + pgx.Identifier{schema}.Sanitize() + " TO " + ident)
	for _, table := range []string{"runs", "runtime_run_principal_snapshots", "runtime_current_attempts", "runtime_run_attempts", "runtime_decision_turns", "runtime_circuit_breakers", "runtime_workspace_checkpoints"} {
		exec("GRANT SELECT ON " + qualified(table) + " TO " + ident)
	}
	checkpoint := qualified("runtime_workspace_checkpoints")
	exec("GRANT INSERT ON " + checkpoint + " TO " + ident)
	cfg, err := pgxpool.ParseConfig(os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.User = role
	cfg.ConnConfig.Password = password
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.ConnConfig.RuntimeParams["default_transaction_read_only"] = "off"
	restrictedPool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restrictedPool.Close)
	var current, session string
	if err := restrictedPool.QueryRow(ctx, "SELECT current_user, session_user").Scan(&current, &session); err != nil || current != role || session != role {
		t.Fatalf("unexpected database identity: %q %q (%v)", current, session, err)
	}
	restricted := postgres.New(restrictedPool)
	save := func() error {
		return restricted.SaveWorkspaceCheckpoint(ctx, scope, prepared.ExecutionID, expected, reference, inline)
	}
	recover := func() (contextdata.VerifiedWorkspaceInline, error) {
		return restricted.RecoverWorkspaceCheckpoint(ctx, scope, prepared.ExecutionID, expected, reference, inline)
	}
	assertAbsent := func(t *testing.T) {
		t.Helper()
		var count int
		if err := pool.QueryRow(ctx, "SELECT count(*) FROM "+checkpoint+" WHERE turn_id=$1::uuid", prepared.TurnID).Scan(&count); err != nil || count != 0 {
			t.Fatalf("denied transaction persisted a fact: %d %v", count, err)
		}
	}
	assertRecord := func(t *testing.T) {
		t.Helper()
		var got []byte
		if err := pool.QueryRow(ctx, "SELECT checkpoint FROM "+checkpoint+" WHERE turn_id=$1::uuid", prepared.TurnID).Scan(&got); err != nil || !bytes.Equal(got, record) {
			t.Fatalf("committed fact changed: %v", err)
		}
	}
	assertDenied := func(t *testing.T, saveAlso bool) {
		t.Helper()
		if saveAlso {
			if err := save(); !errors.Is(err, run.ErrRepositoryUnavailable) {
				t.Fatalf("expected Store save denial: %v", err)
			}
		}
		got, err := recover()
		if !errors.Is(err, run.ErrRepositoryUnavailable) || got.Content() != nil || got.ReferenceDigest() != "" {
			t.Fatalf("denied recovery exposed content: %v", err)
		}
	}
	grantRun := "GRANT UPDATE (updated_at) ON " + qualified("runs") + " TO " + ident
	grantBreaker := "GRANT UPDATE (updated_at) ON " + qualified("runtime_circuit_breakers") + " TO " + ident
	t.Run("missing_run_lock_denied", func(t *testing.T) {
		assertDenied(t, true)
		assertAbsent(t)
	})
	exec(grantRun)
	t.Run("missing_breaker_lock_denied", func(t *testing.T) {
		assertDenied(t, true)
		assertAbsent(t)
	})
	exec(grantBreaker)
	t.Run("restricted_save_recover", func(t *testing.T) {
		for i := 0; i < 2; i++ {
			if err := save(); err != nil {
				t.Fatalf("restricted Save pass %d: %v", i, err)
			}
		}
		got, err := recover()
		if err != nil || !bytes.Equal(got.Content(), raw) {
			t.Fatalf("restricted Recover: %v", err)
		}
		assertRecord(t)
	})
	t.Run("revoked_insert_denied", func(t *testing.T) {
		exec("REVOKE INSERT ON " + checkpoint + " FROM " + ident)
		defer exec("GRANT INSERT ON " + checkpoint + " TO " + ident)
		if err := save(); !errors.Is(err, run.ErrRepositoryUnavailable) {
			t.Fatalf("revoked INSERT accepted: %v", err)
		}
		got, err := recover()
		if err != nil || !bytes.Equal(got.Content(), raw) {
			t.Fatalf("INSERT revoke broke authorized read: %v", err)
		}
		assertRecord(t)
	})
	t.Run("revoked_select_denied", func(t *testing.T) {
		exec("REVOKE SELECT ON " + checkpoint + " FROM " + ident)
		defer exec("GRANT SELECT ON " + checkpoint + " TO " + ident)
		assertDenied(t, true)
		assertRecord(t)
	})
	t.Run("revoked_run_lock_denied", func(t *testing.T) {
		exec("REVOKE UPDATE (updated_at) ON " + qualified("runs") + " FROM " + ident)
		defer exec(grantRun)
		assertDenied(t, true)
		assertRecord(t)
	})
	t.Run("restored_role_recover", func(t *testing.T) {
		got, err := recover()
		if err != nil || !bytes.Equal(got.Content(), raw) {
			t.Fatalf("restored role could not recover: %v", err)
		}
		assertRecord(t)
	})
}
