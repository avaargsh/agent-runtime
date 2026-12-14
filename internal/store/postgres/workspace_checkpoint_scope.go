package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/avaargsh/agent-runtime/internal/contextdata"
	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// lockWorkspaceCheckpointScope is a local transaction prerequisite for a
// future checkpoint repository. The caller must authenticate the Temporal
// execution, independently authorize the ACP observation, use a Store-owned
// transaction on the pinned schema, and roll back on every error. No caller
// may treat this check as a content read grant or remote effect authorization.
// It does not allocate identities or write a checkpoint.
func (s *Store) lockWorkspaceCheckpointScope(ctx context.Context, tx pgx.Tx, scope contextdata.WorkspaceCheckpointScope, executionID string) error {
	if s == nil || s.pool == nil || ctx == nil || tx == nil {
		return run.ErrRepositoryUnavailable
	}
	if scope.Security.Validate() != nil {
		return contextdata.ErrInvalidWorkspaceContext
	}
	c := scope.Security.Claims()
	for _, value := range []string{c.RunID, c.RunAttemptID, c.TurnID, scope.RunIntentID, executionID} {
		id, err := uuid.Parse(value)
		if err != nil || id.String() != value {
			return contextdata.ErrInvalidWorkspaceContext
		}
	}
	rel, err := s.checkpointRelations()
	if err != nil {
		return run.ErrRepositoryUnavailable
	}
	var isolation string
	if err := tx.QueryRow(ctx, "SHOW transaction_isolation").Scan(&isolation); err != nil {
		return run.ErrRepositoryUnavailable
	}
	if isolation != "read committed" {
		return contextdata.ErrInvalidWorkspaceContext
	}

	// Match the canonical Run -> breaker lock ordering of Temporal identity
	// writers. Acquire the locks before the authority SELECT, so its fresh
	// READ COMMITTED snapshot sees cancellation or new Turns committed while
	// waiting. Supported writers use these rows; privileged DML is outside
	// this guarantee. No remote ACP revocation can be fenced by these locks.
	var locked int
	err = tx.QueryRow(ctx, fmt.Sprintf("SELECT 1 FROM %s WHERE tenant_id=$1 AND run_id=$2::uuid FOR UPDATE", rel.runs), c.TenantID, c.RunID).Scan(&locked)
	if errors.Is(err, pgx.ErrNoRows) {
		return contextdata.ErrInvalidWorkspaceContext
	}
	if err != nil {
		return run.ErrRepositoryUnavailable
	}
	err = tx.QueryRow(ctx, fmt.Sprintf("SELECT 1 FROM %s WHERE scope_kind='RUN' AND scope_id=$1 FOR SHARE", rel.breakers), c.RunID).Scan(&locked)
	if errors.Is(err, pgx.ErrNoRows) {
		return contextdata.ErrInvalidWorkspaceContext
	}
	if err != nil {
		return run.ErrRepositoryUnavailable
	}
	a, err := readGuardExecutionAuthority(ctx, tx, rel, c.TenantID, c.RunID, c.TurnID)
	if errors.Is(err, run.ErrGuardExecutionAuthorityDenied) {
		return contextdata.ErrInvalidWorkspaceContext
	}
	if err != nil {
		return err
	}
	if a.RunAttemptID != c.RunAttemptID || a.AgentID != c.AgentID || a.AgentReleaseID != c.AgentReleaseID ||
		a.SessionID != c.SessionID || a.TemporalExecutionID != executionID {
		return contextdata.ErrInvalidWorkspaceContext
	}

	// The Guard projection intentionally omits the ACP principal and
	// RunIntent. Bind these separately from immutable Runtime-owned rows,
	// never from a reference, checkpoint or a caller-supplied payload.
	var intent string
	var principal run.PrincipalSnapshot
	err = tx.QueryRow(ctx, fmt.Sprintf(`
		SELECT r.run_intent_id::text, p.snapshot_version, p.issuer_spiffe_id, p.project_id,
		       p.subject_id, p.actor_id, p.policy_revision, p.config_digest
		FROM %s r JOIN %s p ON p.tenant_id=r.tenant_id AND p.run_id=r.run_id
		WHERE r.tenant_id=$1 AND r.run_id=$2::uuid
	`, rel.runs, rel.principals), c.TenantID, c.RunID).Scan(&intent, &principal.Version, &principal.IssuerSPIFFEID, &principal.ProjectID,
		&principal.SubjectID, &principal.ActorID, &principal.PolicyRevision, &principal.ConfigDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		return contextdata.ErrInvalidWorkspaceContext
	}
	if err != nil {
		return run.ErrRepositoryUnavailable
	}
	if principal.Validate() != nil || intent != scope.RunIntentID || principal.SubjectID != c.SubjectID ||
		principal.ActorID != c.ActorID || principal.PolicyRevision != c.PolicyRevision {
		return contextdata.ErrInvalidWorkspaceContext
	}
	return nil
}
