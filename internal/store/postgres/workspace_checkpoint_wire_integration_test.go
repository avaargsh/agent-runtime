package postgres_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"testing"

	"github.com/avaargsh/agent-runtime/internal/contextdata"
	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/securitycontext"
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
}
