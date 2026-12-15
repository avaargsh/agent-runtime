package postgres

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/avaargsh/agent-runtime/internal/audit"
	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var ErrFailureObservationDenied = errors.New("historical failure observation unavailable in requested scope")

// FailureObservationRef selects one historical event. These fields are not
// authorization, and the caller must obtain them from verified scope.
type FailureObservationRef struct {
	TenantID, ProjectID, SubjectID string
	RunIntentID, RequestDigest     string
	RunID, AttemptID, TurnID       string
	EventID                        string
}

// HistoricalFailureObservation is an internal forensic projection only.
// ArchivePayloadDigest hashes the stored JSONB text in PostgreSQL; it is
// neither the producer's PayloadDigest nor a signed event-envelope digest.
// No raw payload, reason, resource, trace or effect disposition is returned.
type HistoricalFailureObservation struct {
	Reference            FailureObservationRef
	EventType            audit.EventType
	Outcome              audit.Outcome
	Kind                 audit.FailureObservationKind
	OccurredAt           time.Time
	PolicyRevision       string
	ArchivePayloadDigest string
}

func validFailureObservationDigest(value string) bool {
	if len(value) != 71 || !strings.HasPrefix(value, "sha256:") || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value[7:])
	return err == nil
}

func (ref FailureObservationRef) valid() bool {
	for _, value := range []string{ref.TenantID, ref.ProjectID, ref.SubjectID} {
		if !validProposalAuditScope(value, 255) {
			return false
		}
	}
	if !validProposalAuditScope(ref.EventID, 512) || !validFailureObservationDigest(ref.RequestDigest) {
		return false
	}
	for _, value := range []string{ref.RunIntentID, ref.RunID, ref.AttemptID, ref.TurnID} {
		id, err := uuid.Parse(value)
		if err != nil || id.String() != value {
			return false
		}
	}
	return true
}

// Validate checks selector shape only; it conveys no authorization.
func (ref FailureObservationRef) Validate() error {
	if !ref.valid() {
		return ErrFailureObservationDenied
	}
	return nil
}

// ReadHistoricalFailureObservation binds an exact archived observation to the
// immutable accepted principal and persisted Attempt/Turn in one MVCC read.
// Historical turns remain inspectable; this is not current grant validation,
// an external service endpoint, a retry permit or proof of effect absence.
// A separately authenticated and currently authorized adapter is required
// before this projection can leave Runtime.
func (s *Store) ReadHistoricalFailureObservation(ctx context.Context, ref FailureObservationRef) (HistoricalFailureObservation, error) {
	var empty HistoricalFailureObservation
	if s == nil || s.pool == nil || ctx == nil {
		return empty, run.ErrRepositoryUnavailable
	}
	if !ref.valid() {
		return empty, ErrFailureObservationDenied
	}
	rel, err := s.checkpointRelations()
	if err != nil {
		return empty, run.ErrRepositoryUnavailable
	}
	schema := s.pool.Config().ConnConfig.RuntimeParams["search_path"]
	if schema == "" {
		schema = "public"
	}
	archive := pgx.Identifier{schema, "runtime_security_audit_events"}.Sanitize()
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	var result HistoricalFailureObservation
	var eventType, outcome string
	err = s.pool.QueryRow(ctx, fmt.Sprintf(`
		SELECT e.event_type, e.payload->>'outcome', e.occurred_at, p.policy_revision,
		       CASE WHEN pg_catalog.octet_length(e.payload::text) <= 16384
		            THEN 'sha256:' || pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(e.payload::text, 'UTF8')), 'hex')
		            ELSE '' END
		FROM %s r
		JOIN %s p ON p.tenant_id=r.tenant_id AND p.run_id=r.run_id
		JOIN %s a ON a.tenant_id=r.tenant_id AND a.run_id=r.run_id
		          AND a.run_attempt_id=$7::uuid AND a.workflow_id=r.workflow_id
		JOIN %s t ON t.tenant_id=a.tenant_id AND t.run_id=a.run_id
		          AND t.run_attempt_id=a.run_attempt_id AND t.turn_id=$8::uuid
		          AND t.invocation_id=t.turn_id
		JOIN %s e ON e.tenant_id=r.tenant_id AND e.run_id=r.run_id::text
		          AND e.event_id=$9
		WHERE r.tenant_id=$1 AND p.project_id=$2 AND p.subject_id=$3
		  AND r.run_intent_id=$4::uuid AND r.source_request_digest=$5 AND r.run_id=$6::uuid
		  AND p.snapshot_version='acp-principal/v1'
		  AND e.payload->'identity'=pg_catalog.jsonb_build_object(
		    'tenant_id',r.tenant_id,'subject_id',p.subject_id,'actor_id',p.actor_id,
		    'agent_id',r.agent_id,'agent_release_id',r.agent_release_id,'session_id',r.session_id,
		    'run_id',r.run_id::text,'run_attempt_id',a.run_attempt_id::text,
		    'turn_id',t.turn_id::text,'policy_revision',p.policy_revision)
		  AND e.payload->>'event_id'=e.event_id
		  AND e.payload->>'event_type'=e.event_type
		  AND e.payload->>'source'=e.source
		  AND COALESCE(e.payload->>'payload_digest','')=e.payload_digest
		  AND e.event_type IN ('MODEL_REQUEST_FAILED','TOOL_CALL_FAILED','POLICY_DENIED','SECURITY_DENIED')
		  AND pg_catalog.jsonb_typeof(e.payload->'outcome')='string'
	`, rel.runs, rel.principals, rel.attempts, rel.turns, archive),
		ref.TenantID, ref.ProjectID, ref.SubjectID, ref.RunIntentID, ref.RequestDigest,
		ref.RunID, ref.AttemptID, ref.TurnID, ref.EventID,
	).Scan(&eventType, &outcome, &result.OccurredAt, &result.PolicyRevision, &result.ArchivePayloadDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		return empty, ErrFailureObservationDenied
	}
	if err != nil || ctx.Err() != nil {
		return empty, run.ErrRepositoryUnavailable
	}
	result.EventType, result.Outcome = audit.EventType(eventType), audit.Outcome(outcome)
	result.Kind, err = audit.ClassifyFailureObservation(result.EventType, result.Outcome)
	if err != nil || result.OccurredAt.IsZero() || !validProposalAuditScope(result.PolicyRevision, 255) ||
		!validFailureObservationDigest(result.ArchivePayloadDigest) {
		return empty, ErrFailureObservationDenied
	}
	result.Reference = ref
	result.OccurredAt = result.OccurredAt.UTC()
	return result, nil
}
