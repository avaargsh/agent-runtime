package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// PrepareDisposableCoding records one immutable, pre-authority input
// checkpoint. executionID must come from trusted Temporal Activity metadata.
// It does not dispatch a task, issue a permit, or change Run status.
func (s *Store) PrepareDisposableCoding(ctx context.Context, ref run.AcceptedCodingRef, executionID string) (run.CodingCheckpoint, error) {
	var empty run.CodingCheckpoint
	id, err := uuid.Parse(executionID)
	if ref.Validate() != nil || err != nil || id.String() != executionID {
		return empty, run.ErrDisposableIssueInput
	}
	rel, err := s.checkpointRelations()
	if err != nil {
		return empty, run.ErrRepositoryUnavailable
	}
	schema := s.pool.Config().ConnConfig.RuntimeParams["search_path"]
	if schema == "" {
		schema = "public"
	}
	table := pgx.Identifier{schema, "runtime_coding_checkpoints"}.Sanitize()

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return empty, run.ErrRepositoryUnavailable
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	var raw []byte
	var p run.PrincipalSnapshot
	err = tx.QueryRow(ctx, fmt.Sprintf(`
		SELECT r.input, p.snapshot_version, p.issuer_spiffe_id, p.project_id,
		       p.subject_id,p.actor_id,p.policy_revision,p.config_digest
		FROM %s r JOIN %s p ON p.tenant_id=r.tenant_id AND p.run_id=r.run_id
		WHERE r.tenant_id=$1 AND r.run_id=$2::uuid AND r.workflow_id=$3
		  AND r.run_intent_id=$4::uuid AND r.source_request_digest=$5 AND r.status='QUEUED'
		FOR UPDATE OF r
	`, rel.runs, rel.principals), ref.TenantID, ref.RunID, ref.WorkflowID, ref.RunIntentID, ref.RequestDigest).
		Scan(&raw, &p.Version, &p.IssuerSPIFFEID, &p.ProjectID, &p.SubjectID, &p.ActorID, &p.PolicyRevision, &p.ConfigDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		return empty, run.ErrDisposableIssueInput
	}
	if err != nil {
		return empty, run.ErrRepositoryUnavailable
	}
	if p.Validate() != nil {
		return empty, run.ErrDisposableIssueInput
	}
	_, digest, err := run.DecodeDisposableIssueInput(raw)
	if err != nil {
		return empty, err
	}
	// Reuse the locked Runtime-owned allocator and its breaker checks.
	bound, err := s.bindTemporalTurn(ctx, tx, ref.TenantID, ref.RunID, ref.WorkflowID, executionID, 1)
	if err != nil {
		return empty, err
	}
	want := run.CodingCheckpoint{AcceptedCodingRef: ref, ExecutionID: bound.TemporalExecutionID,
		AttemptID: bound.RunAttemptID, TurnID: bound.TurnID, InputDigest: digest,
		PolicyRevision: p.PolicyRevision, ConfigDigest: p.ConfigDigest}
	if _, err := tx.Exec(ctx, fmt.Sprintf(`
		INSERT INTO %s (run_id,tenant_id,run_intent_id,request_digest,workflow_id,
		  execution_id,attempt_id,turn_id,input_digest,policy_revision,config_digest)
		VALUES ($1::uuid,$2,$3::uuid,$4,$5,$6::uuid,$7::uuid,$8::uuid,$9,$10,$11)
		ON CONFLICT (run_id) DO NOTHING
	`, table), ref.RunID, ref.TenantID, ref.RunIntentID, ref.RequestDigest, ref.WorkflowID,
		want.ExecutionID, want.AttemptID, want.TurnID, want.InputDigest, want.PolicyRevision, want.ConfigDigest); err != nil {
		return empty, run.ErrRepositoryUnavailable
	}
	var got run.CodingCheckpoint
	err = tx.QueryRow(ctx, fmt.Sprintf(`
		SELECT tenant_id,run_id::text,workflow_id,run_intent_id::text,request_digest,
		       execution_id::text,attempt_id::text,turn_id::text,input_digest,policy_revision,config_digest
		FROM %s WHERE tenant_id=$1 AND run_id=$2::uuid
	`, table), ref.TenantID, ref.RunID).Scan(
		&got.TenantID, &got.RunID, &got.WorkflowID, &got.RunIntentID, &got.RequestDigest,
		&got.ExecutionID, &got.AttemptID, &got.TurnID, &got.InputDigest, &got.PolicyRevision, &got.ConfigDigest)
	if err != nil {
		return empty, run.ErrRepositoryUnavailable
	}
	if got != want {
		return empty, run.ErrDisposableIssueInput
	}
	if err := tx.Commit(ctx); err != nil {
		return empty, run.ErrRepositoryUnavailable
	}
	return got, nil
}
