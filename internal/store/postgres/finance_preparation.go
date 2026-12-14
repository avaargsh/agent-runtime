package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/avaargsh/agent-runtime/internal/financeinput"
	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var ErrFinancePreparationDenied = errors.New("finance preparation denied")

// FinancePreparation is a server-only read projection, not a permit. Keep
// Query and Principal out of workflow history and public responses.
type FinancePreparation struct {
	Identity  run.Identity
	Principal run.PrincipalSnapshot
	Turn      run.TemporalTurnIdentity
	Query     json.RawMessage
}

// LoadFinancePreparation reads the exact admitted Run and its delivered
// finance start binding in one database snapshot. executionID must come
// from trusted Temporal Activity metadata; this method is not a transport
// authenticator. A current live authorization check is still required before
// any external execution. This read neither allocates identities nor changes
// lifecycle state.
func (s *Store) LoadFinancePreparation(ctx context.Context, ref run.AcceptedDecisionRef, executionID string) (FinancePreparation, error) {
	var empty FinancePreparation
	if s == nil || s.pool == nil || ctx == nil || ctx.Err() != nil {
		return empty, run.ErrRepositoryUnavailable
	}
	id, err := uuid.Parse(executionID)
	if ref.Validate() != nil || err != nil || id.String() != executionID {
		return empty, ErrFinancePreparationDenied
	}
	rel, err := s.checkpointRelations()
	if err != nil {
		return empty, run.ErrRepositoryUnavailable
	}
	_, _, outbox, err := s.runIntentRelations()
	if err != nil {
		return empty, run.ErrRepositoryUnavailable
	}
	var got FinancePreparation
	var raw []byte
	err = s.pool.QueryRow(ctx, fmt.Sprintf(`
		SELECT r.input, r.run_id::text, r.tenant_id, r.agent_id, r.agent_release_id, r.session_id,
		       p.snapshot_version, p.issuer_spiffe_id, p.project_id, p.subject_id,
		       p.actor_id, p.policy_revision, p.config_digest,
		       a.temporal_execution_id::text, a.run_attempt_id::text, t.turn_id::text,
		       t.invocation_id::text, t.turn_index, c.generation, c.breaker_epoch
		FROM %s r
		JOIN %s p ON p.tenant_id=r.tenant_id AND p.run_id=r.run_id
		JOIN %s c ON c.tenant_id=r.tenant_id AND c.run_id=r.run_id
		JOIN %s a ON a.tenant_id=r.tenant_id AND a.run_id=r.run_id AND a.run_attempt_id=c.attempt_id
		JOIN %s t ON t.tenant_id=r.tenant_id AND t.run_id=r.run_id AND t.run_attempt_id=a.run_attempt_id
		JOIN %s b ON b.scope_kind='RUN' AND b.scope_id=r.run_id::text
		WHERE r.tenant_id=$1 AND r.run_id=$2::uuid AND r.workflow_id=$3
		  AND r.run_intent_id=$4::uuid AND r.source_request_digest=$5
		  AND r.status IN ('QUEUED','RUNNING')
		  AND a.workflow_id=r.workflow_id AND a.temporal_execution_id=$6::uuid
		  AND t.turn_index=1 AND c.generation=1 AND c.breaker_epoch=1
		  AND b.state='CLOSED' AND b.epoch=1 AND b.version=1
		  AND (SELECT count(*) FROM %s x WHERE x.tenant_id=r.tenant_id AND x.run_id=r.run_id)=1
		  AND EXISTS (SELECT 1 FROM %s o WHERE o.tenant_id=r.tenant_id AND o.aggregate_id=r.run_id
		    AND o.event_type='RUN_START_REQUESTED_FINANCE_V1' AND o.delivered_at IS NOT NULL
		    AND o.payload->>'tenant_id'=r.tenant_id AND o.payload->>'run_id'=r.run_id::text
		    AND o.payload->>'workflow_id'=r.workflow_id AND o.payload->>'run_intent_id'=r.run_intent_id::text
		    AND o.payload->>'request_digest'=r.source_request_digest)
	`, rel.runs, rel.principals, rel.currentAttempts, rel.attempts, rel.turns, rel.breakers, rel.attempts, outbox),
		ref.TenantID, ref.RunID, ref.WorkflowID, ref.RunIntentID, ref.RequestDigest, executionID).
		Scan(&raw, &got.Identity.RunID, &got.Identity.TenantID, &got.Identity.AgentID, &got.Identity.AgentReleaseID,
			&got.Identity.SessionID, &got.Principal.Version, &got.Principal.IssuerSPIFFEID, &got.Principal.ProjectID,
			&got.Principal.SubjectID, &got.Principal.ActorID, &got.Principal.PolicyRevision, &got.Principal.ConfigDigest,
			&got.Turn.TemporalExecutionID, &got.Turn.RunAttemptID, &got.Turn.TurnID, &got.Turn.InvocationID,
			&got.Turn.TurnIndex, &got.Turn.AttemptGeneration, &got.Turn.BreakerEpoch)
	if errors.Is(err, pgx.ErrNoRows) {
		return empty, ErrFinancePreparationDenied
	}
	if err != nil {
		return empty, run.ErrRepositoryUnavailable
	}
	got.Turn.TenantID, got.Turn.RunID, got.Turn.WorkflowID = ref.TenantID, ref.RunID, ref.WorkflowID
	if got.Identity.Validate() != nil || got.Principal.Validate() != nil || got.Turn.Validate() != nil ||
		got.Identity.TenantID != ref.TenantID || got.Identity.RunID != ref.RunID || got.Turn.TemporalExecutionID != executionID {
		return empty, ErrFinancePreparationDenied
	}
	got.Query, err = financeinput.Decode(raw)
	if err != nil {
		return empty, ErrFinancePreparationDenied
	}
	if ctx.Err() != nil {
		return empty, run.ErrRepositoryUnavailable
	}
	return got, nil
}
