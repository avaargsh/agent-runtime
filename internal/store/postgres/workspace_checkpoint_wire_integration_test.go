package postgres_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"

	"github.com/avaargsh/agent-runtime/internal/contextdata"
	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/securitycontext"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This test-only table exercises the exact wire representation in the existing
// isolated PostgreSQL schema. It is not a production migration or store API.
func TestWorkspaceCheckpointPostgresWireRoundTrip(t *testing.T) {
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
	if _, err := pool.Exec(ctx, `CREATE TABLE test_workspace_checkpoint_wire (
		turn_id uuid PRIMARY KEY REFERENCES runtime_decision_turns(turn_id),
		checkpoint bytea NOT NULL CHECK (octet_length(checkpoint) BETWEEN 1 AND 1024)
	)`); err != nil {
		t.Fatal(err)
	}
	// Reuse the existing immutable execution identity trigger in this test
	// schema only. No production checkpoint table or migration is installed.
	for _, sql := range []string{
		"CREATE TRIGGER test_checkpoint_no_mutation BEFORE UPDATE OR DELETE ON test_workspace_checkpoint_wire FOR EACH ROW EXECUTE FUNCTION reject_runtime_execution_identity_mutation()",
		"CREATE TRIGGER test_checkpoint_no_truncate BEFORE TRUNCATE ON test_workspace_checkpoint_wire FOR EACH STATEMENT EXECUTE FUNCTION reject_runtime_execution_identity_mutation()",
		"ALTER TABLE test_workspace_checkpoint_wire ENABLE ALWAYS TRIGGER test_checkpoint_no_mutation",
		"ALTER TABLE test_workspace_checkpoint_wire ENABLE ALWAYS TRIGGER test_checkpoint_no_truncate",
	} {
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	// Commit through a separate pool and then close it to ensure the read is
	// not a same-connection or in-memory replay.
	writer, err := pgxpool.NewWithConfig(ctx, pool.Config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writer.Close)
	tag, err := writer.Exec(ctx, `INSERT INTO test_workspace_checkpoint_wire (turn_id,checkpoint) VALUES ($1::uuid,$2)`, prepared.TurnID, record)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("persist fixture: %v", err)
	}
	writer.Close()
	reader, err := pgxpool.NewWithConfig(ctx, pool.Config())
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var saved []byte
	var normalized string
	if err := reader.QueryRow(ctx, `SELECT checkpoint, convert_from(checkpoint,'UTF8')::jsonb::text FROM test_workspace_checkpoint_wire WHERE turn_id=$1::uuid`, prepared.TurnID).Scan(&saved, &normalized); err != nil {
		t.Fatal(err)
	}
	t.Run("bytea_exact_reopen", func(t *testing.T) {
		if !bytes.Equal(record, saved) || contextdata.ValidateWorkspaceCheckpointRecord(saved) != nil {
			t.Fatal("persisted canonical bytes changed")
		}
		got, err := contextdata.RecoverWorkspaceCheckpoint(scope, expected, saved, reference, inline)
		if err != nil || !bytes.Equal(got.Content(), raw) {
			t.Fatalf("persisted checkpoint recovery: %v", err)
		}
	})
	t.Run("jsonb_text_not_canonical", func(t *testing.T) {
		if bytes.Equal(saved, []byte(normalized)) || contextdata.ValidateWorkspaceCheckpointRecord([]byte(normalized)) != contextdata.ErrInvalidWorkspaceContext {
			t.Fatal("JSONB textual projection unexpectedly treated as exact wire")
		}
	})
	t.Run("stale_observation_denied", func(t *testing.T) {
		stale := expected
		stale.ManifestRevision++
		got, err := contextdata.RecoverWorkspaceCheckpoint(scope, stale, saved, reference, inline)
		if err != contextdata.ErrInvalidWorkspaceContext || got.Content() != nil {
			t.Fatal("stale observation restored data")
		}
	})
	// Prototype one immutable record per fixture Turn. Explicit READ COMMITTED
	// and a separate SELECT avoid reusing the INSERT statement's snapshot.
	// This is not an authority fence or a production repository implementation.
	replay := func(candidate []byte) error {
		if err := contextdata.ValidateWorkspaceCheckpointRecord(candidate); err != nil {
			return err
		}
		tx, err := reader.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			return err
		}
		defer tx.Rollback(context.WithoutCancel(ctx))
		if _, err := tx.Exec(ctx, `INSERT INTO test_workspace_checkpoint_wire (turn_id,checkpoint) VALUES ($1::uuid,$2) ON CONFLICT (turn_id) DO NOTHING`, prepared.TurnID, candidate); err != nil {
			return err
		}
		var persisted []byte
		if err := tx.QueryRow(ctx, `SELECT checkpoint FROM test_workspace_checkpoint_wire WHERE turn_id=$1::uuid`, prepared.TurnID).Scan(&persisted); err != nil {
			return err
		}
		if !bytes.Equal(candidate, persisted) {
			return contextdata.ErrInvalidWorkspaceContext
		}
		return tx.Commit(ctx)
	}
	newExpected := expected
	newExpected.ManifestRevision++
	newReference := bytes.Replace(reference, []byte(`"manifest_revision":1`), []byte(`"manifest_revision":2`), 1)
	newInline := bytes.Replace(inline, []byte(`"manifest_revision":1`), []byte(`"manifest_revision":2`), 1)
	conflict, err := contextdata.BuildWorkspaceCheckpoint(scope, newExpected, newReference, newInline)
	if err != nil || bytes.Equal(conflict, record) {
		t.Fatalf("fixture requires a distinct valid record: %v", err)
	}
	t.Run("identical_replay", func(t *testing.T) {
		if err := replay(record); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("conflicting_replay", func(t *testing.T) {
		if err := replay(conflict); err != contextdata.ErrInvalidWorkspaceContext {
			t.Fatalf("different valid record was not rejected: %v", err)
		}
	})
	t.Run("concurrent_replay", func(t *testing.T) {
		const workers = 8
		results := make(chan error, workers)
		start := make(chan struct{})
		for i := 0; i < workers; i++ {
			go func(i int) {
				<-start
				candidate, want := record, error(nil)
				if i%2 != 0 {
					candidate, want = conflict, contextdata.ErrInvalidWorkspaceContext
				}
				if err := replay(candidate); err != want {
					results <- fmt.Errorf("worker %d: got %v, want %v", i, err, want)
					return
				}
				results <- nil
			}(i)
		}
		close(start)
		for i := 0; i < workers; i++ {
			if err := <-results; err != nil {
				t.Error(err)
			}
		}
	})
	for _, mutation := range []struct{ name, sql string }{
		{"update_denied", "UPDATE test_workspace_checkpoint_wire SET checkpoint=checkpoint"},
		{"delete_denied", "DELETE FROM test_workspace_checkpoint_wire"},
		{"truncate_denied", "TRUNCATE test_workspace_checkpoint_wire"},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			_, err := reader.Exec(ctx, mutation.sql)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "P0001" || pgErr.Message != "immutable Runtime Attempt/Turn execution identity" {
				t.Fatalf("expected immutable trigger rejection: %v", err)
			}
		})
	}
	t.Run("one_unchanged_record", func(t *testing.T) {
		var count int
		var persisted []byte
		if err := reader.QueryRow(ctx, "SELECT count(*) FROM test_workspace_checkpoint_wire").Scan(&count); err != nil || count != 1 {
			t.Fatalf("unexpected checkpoint count %d: %v", count, err)
		}
		if err := reader.QueryRow(ctx, "SELECT checkpoint FROM test_workspace_checkpoint_wire WHERE turn_id=$1::uuid", prepared.TurnID).Scan(&persisted); err != nil || !bytes.Equal(persisted, record) {
			t.Fatalf("committed checkpoint changed: %v", err)
		}
	})
}
