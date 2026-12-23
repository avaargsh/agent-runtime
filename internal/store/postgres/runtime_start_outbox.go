package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// maxRuntimeStartAttempts bounds duplicate external Start attempts. Exhausted
// entries remain undelivered for explicit reconciliation, never marked FAILED.
const maxRuntimeStartAttempts = 5

const financeStartEventType = "RUN_START_REQUESTED_FINANCE_V1"

var (
	ErrInvalidRuntimeStartLease = errors.New("invalid Runtime start Outbox lease")
	ErrRuntimeStartLeaseLost    = errors.New("Runtime start Outbox lease expired or fenced")
)

// RuntimeStartLease describes an ACP-sourced Run already committed in Runtime.
// The identifiers come from joined Runs, never from a message payload.
type RuntimeStartLease struct {
	OutboxID      string
	TenantID      string
	RunIntentID   string
	RequestDigest string
	RunID         string
	WorkflowID    string
	Owner         string
	Attempt       int32
}

// ClaimRuntimeStart leases one committed ACP-originated start record.
// Terminal Runs are not claimable, and their unresolved Outbox evidence is
// retained for explicit recovery. This is not cancellation of a prior Start.
// It does not execute or authorize a Run. Starting Temporal still requires
// the separately ratified principal/policy snapshot.
func (s *Store) ClaimRuntimeStart(ctx context.Context, owner string, ttl time.Duration) (RuntimeStartLease, bool, error) {
	return s.claimRuntimeStart(ctx, owner, ttl, runStartEventType)
}

// ClaimFinanceRuntimeStart leases only finance-profile events. Claiming
// is admission bookkeeping, not permission to execute a business query.
func (s *Store) ClaimFinanceRuntimeStart(ctx context.Context, owner string, ttl time.Duration) (RuntimeStartLease, bool, error) {
	return s.claimRuntimeStart(ctx, owner, ttl, financeStartEventType)
}

// ClaimAcceptedDecisionStart targets one explicitly selected accepted SRE Run.
// A new start must match the typed business input and current closed breaker
// before the lease is mutated. Previously attempted starts remain inspect-only
// (including historical invalid inputs); never submit a replacement workflow.
func (s *Store) ClaimAcceptedDecisionStart(ctx context.Context, ref run.AcceptedDecisionRef, owner string, ttl time.Duration) (RuntimeStartLease, bool, error) {
	if s == nil || s.pool == nil || ref.Validate() != nil || !validRuntimeStartOwner(owner) || ttl < time.Microsecond {
		return RuntimeStartLease{}, false, ErrInvalidRuntimeStartLease
	}
	runTable, _, outboxTable, err := s.runIntentRelations()
	if err != nil {
		return RuntimeStartLease{}, false, err
	}
	rel, err := s.checkpointRelations()
	if err != nil {
		return RuntimeStartLease{}, false, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RuntimeStartLease{}, false, run.ErrRepositoryUnavailable
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	var raw []byte
	var attempts int32
	var breakerState string
	err = tx.QueryRow(ctx, fmt.Sprintf(`
        SELECT r.input, o.attempts, b.state
        FROM %s r
        JOIN %s o ON o.aggregate_id=r.run_id AND o.tenant_id=r.tenant_id
        JOIN %s b ON b.scope_kind='RUN' AND b.scope_id=r.run_id::text
        WHERE r.tenant_id=$1 AND r.run_id=$2::uuid AND r.run_intent_id=$3::uuid
          AND r.source_request_digest=$4 AND r.workflow_id=$5
          AND r.status IN ('QUEUED','RUNNING')
          AND o.event_type='RUN_START_REQUESTED' AND o.delivered_at IS NULL
        FOR UPDATE OF o FOR SHARE OF r,b
    `, runTable, outboxTable, rel.breakers), ref.TenantID, ref.RunID, ref.RunIntentID, ref.RequestDigest, ref.WorkflowID).Scan(&raw, &attempts, &breakerState)
	if errors.Is(err, pgx.ErrNoRows) {
		return RuntimeStartLease{}, false, nil
	}
	if err != nil {
		return RuntimeStartLease{}, false, run.ErrRepositoryUnavailable
	}
	if attempts == 0 {
		if _, err := run.DigestSREDecisionInput(raw); err != nil || breakerState != "CLOSED" {
			return RuntimeStartLease{}, false, run.ErrDecisionPreparationDenied
		}
	}
	lease, found, err := s.claimRuntimeStartWith(ctx, tx, owner, ttl, runStartEventType, &ref)
	if err != nil || !found {
		return lease, found, err
	}
	if err := tx.Commit(ctx); err != nil {
		return RuntimeStartLease{}, false, run.ErrRepositoryUnavailable
	}
	return lease, true, nil
}

func (s *Store) claimRuntimeStart(ctx context.Context, owner string, ttl time.Duration, eventType string) (RuntimeStartLease, bool, error) {
	if s == nil || s.pool == nil {
		return RuntimeStartLease{}, false, errors.New("Runtime PostgreSQL store unavailable")
	}
	return s.claimRuntimeStartWith(ctx, s.pool, owner, ttl, eventType, nil)
}

func (s *Store) claimRuntimeStartWith(ctx context.Context, q checkpointQueryer, owner string, ttl time.Duration, eventType string, ref *run.AcceptedDecisionRef) (RuntimeStartLease, bool, error) {
	if s == nil || s.pool == nil {
		return RuntimeStartLease{}, false, errors.New("Runtime PostgreSQL store unavailable")
	}
	if !validRuntimeStartOwner(owner) || ttl < time.Microsecond {
		return RuntimeStartLease{}, false, ErrInvalidRuntimeStartLease
	}
	runTable, principalTable, outboxTable, err := s.runIntentRelations()
	if err != nil {
		return RuntimeStartLease{}, false, err
	}
	var lease RuntimeStartLease
	args := []any{owner, ttl.Microseconds(), maxRuntimeStartAttempts, eventType}
	selector := ""
	if ref != nil {
		selector = " AND r.tenant_id=$5 AND r.run_id=$6::uuid AND r.run_intent_id=$7::uuid AND r.source_request_digest=$8 AND r.workflow_id=$9"
		args = append(args, ref.TenantID, ref.RunID, ref.RunIntentID, ref.RequestDigest, ref.WorkflowID)
	}
	query := fmt.Sprintf(`
		WITH candidate AS (
			SELECT o.outbox_id
			FROM %s AS o
			JOIN %s AS r ON r.run_id = o.aggregate_id AND r.tenant_id = o.tenant_id
			JOIN %s AS p
			  ON p.run_id = r.run_id AND p.tenant_id = r.tenant_id
			WHERE o.event_type = $4
			  AND ((r.input->>'schema') IS NOT DISTINCT FROM 'data-agent.finance-query.v1')
			       = ($4 = 'RUN_START_REQUESTED_FINANCE_V1')
			  AND r.status IN ('QUEUED','RUNNING')
			  AND r.run_intent_id IS NOT NULL
			  AND r.source_request_digest IS NOT NULL
			  AND p.snapshot_version = 'acp-principal/v1'
			  AND r.workflow_id = 'agent-run/v1/' || r.run_id::text
			  AND o.payload->>'tenant_id' = r.tenant_id
			  AND o.payload->>'run_id' = r.run_id::text
			  AND o.payload->>'workflow_id' = r.workflow_id
			  AND o.payload->>'run_intent_id' = r.run_intent_id::text
			  AND o.payload->>'request_digest' = r.source_request_digest
			  AND o.delivered_at IS NULL
			  AND o.attempts < $3
			  AND o.available_at <= clock_timestamp()
			  AND (o.lease_owner IS NULL OR o.lease_expires_at <= clock_timestamp()) %s
			ORDER BY o.available_at, o.created_at, o.outbox_id
			LIMIT 1 FOR UPDATE OF o SKIP LOCKED
		)
		UPDATE %s AS o
		SET attempts = o.attempts + 1,
			lease_owner = $1,
			lease_expires_at = clock_timestamp() + ($2::bigint * interval '1 microsecond')
		FROM candidate, %s AS r
		WHERE o.outbox_id = candidate.outbox_id AND r.run_id = o.aggregate_id
		RETURNING o.outbox_id::text, o.tenant_id, r.run_intent_id::text,
			r.source_request_digest, r.run_id::text, r.workflow_id,
			o.lease_owner, o.attempts
	`, outboxTable, runTable, principalTable, selector, outboxTable, runTable)
	err = q.QueryRow(ctx, query, args...).Scan(
		&lease.OutboxID, &lease.TenantID, &lease.RunIntentID,
		&lease.RequestDigest, &lease.RunID, &lease.WorkflowID,
		&lease.Owner, &lease.Attempt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return RuntimeStartLease{}, false, nil
	}
	if err != nil {
		return RuntimeStartLease{}, false, fmt.Errorf("claim Runtime start Outbox: %w", err)
	}
	if !validRuntimeStartLease(lease) {
		return RuntimeStartLease{}, false, ErrInvalidRuntimeStartLease
	}
	return lease, true, nil
}

// AcknowledgeRuntimeStart is permitted only after authoritative Temporal
// acceptance/identity reconciliation. An expired worker cannot ACK.
func (s *Store) AcknowledgeRuntimeStart(ctx context.Context, lease RuntimeStartLease) error {
	return s.acknowledgeRuntimeStart(ctx, lease, runStartEventType)
}

// AcknowledgeFinanceRuntimeStart cannot acknowledge a legacy/SRE claim.
func (s *Store) AcknowledgeFinanceRuntimeStart(ctx context.Context, lease RuntimeStartLease) error {
	return s.acknowledgeRuntimeStart(ctx, lease, financeStartEventType)
}

func (s *Store) acknowledgeRuntimeStart(ctx context.Context, lease RuntimeStartLease, eventType string) error {
	if s == nil || s.pool == nil {
		return errors.New("Runtime PostgreSQL store unavailable")
	}
	if !validRuntimeStartLease(lease) {
		return ErrInvalidRuntimeStartLease
	}
	runTable, _, outboxTable, err := s.runIntentRelations()
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, fmt.Sprintf(`
		UPDATE %s AS o
		SET delivered_at = clock_timestamp(), lease_owner = NULL,
			lease_expires_at = NULL, last_error = NULL
		FROM %s AS r
		WHERE o.outbox_id = $1::uuid AND o.tenant_id = $2
		  AND o.aggregate_id = $3::uuid AND o.event_type = $6
		  AND o.delivered_at IS NULL AND o.attempts = $4
		  AND o.lease_owner = $5 AND o.lease_expires_at > clock_timestamp()
		  AND r.run_id = o.aggregate_id AND r.tenant_id = o.tenant_id
		  AND r.run_intent_id::text = $7 AND r.source_request_digest = $8 AND r.workflow_id = $9
		  AND ((r.input->>'schema') IS NOT DISTINCT FROM 'data-agent.finance-query.v1')
		       = ($6 = 'RUN_START_REQUESTED_FINANCE_V1')
		  AND o.payload->>'tenant_id' = r.tenant_id
		  AND o.payload->>'run_id' = r.run_id::text
		  AND o.payload->>'run_intent_id' = r.run_intent_id::text
		  AND o.payload->>'request_digest' = r.source_request_digest
		  AND o.payload->>'workflow_id' = r.workflow_id
	`, outboxTable, runTable), lease.OutboxID, lease.TenantID, lease.RunID, lease.Attempt, lease.Owner, eventType,
		lease.RunIntentID, lease.RequestDigest, lease.WorkflowID)
	if err != nil {
		return fmt.Errorf("acknowledge Runtime start Outbox: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrRuntimeStartLeaseLost
	}
	return nil
}

// ReleaseRuntimeStart retains the UNKNOWN outcome. Another worker may
// reconcile Temporal and retry only using the same canonical Workflow ID.
func (s *Store) ReleaseRuntimeStart(ctx context.Context, lease RuntimeStartLease, retryDelay time.Duration) error {
	return s.releaseRuntimeStart(ctx, lease, retryDelay, runStartEventType)
}

// ReleaseFinanceRuntimeStart retains an uncertain finance start on its
// own queue without making it visible to the legacy/SRE consumer.
func (s *Store) ReleaseFinanceRuntimeStart(ctx context.Context, lease RuntimeStartLease, retryDelay time.Duration) error {
	return s.releaseRuntimeStart(ctx, lease, retryDelay, financeStartEventType)
}

func (s *Store) releaseRuntimeStart(ctx context.Context, lease RuntimeStartLease, retryDelay time.Duration, eventType string) error {
	if s == nil || s.pool == nil {
		return errors.New("Runtime PostgreSQL store unavailable")
	}
	if !validRuntimeStartLease(lease) || retryDelay < time.Microsecond {
		return ErrInvalidRuntimeStartLease
	}
	runTable, _, outboxTable, err := s.runIntentRelations()
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, fmt.Sprintf(`
		UPDATE %s AS o
		SET available_at = clock_timestamp() + ($6::bigint * interval '1 microsecond'),
			lease_owner = NULL, lease_expires_at = NULL,
			last_error = 'TEMPORAL_ACK_UNCERTAIN'
		FROM %s AS r
		WHERE o.outbox_id = $1::uuid AND o.tenant_id = $2
		  AND o.aggregate_id = $3::uuid AND o.event_type = $7
		  AND o.delivered_at IS NULL AND o.attempts = $4
		  AND o.lease_owner = $5 AND o.lease_expires_at > clock_timestamp()
		  AND r.run_id = o.aggregate_id AND r.tenant_id = o.tenant_id
		  AND r.run_intent_id::text = $8 AND r.source_request_digest = $9 AND r.workflow_id = $10
		  AND ((r.input->>'schema') IS NOT DISTINCT FROM 'data-agent.finance-query.v1')
		       = ($7 = 'RUN_START_REQUESTED_FINANCE_V1')
		  AND o.payload->>'tenant_id' = r.tenant_id
		  AND o.payload->>'run_id' = r.run_id::text
		  AND o.payload->>'run_intent_id' = r.run_intent_id::text
		  AND o.payload->>'request_digest' = r.source_request_digest
		  AND o.payload->>'workflow_id' = r.workflow_id
	`, outboxTable, runTable), lease.OutboxID, lease.TenantID, lease.RunID, lease.Attempt, lease.Owner, retryDelay.Microseconds(), eventType,
		lease.RunIntentID, lease.RequestDigest, lease.WorkflowID)
	if err != nil {
		return fmt.Errorf("release Runtime start Outbox: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrRuntimeStartLeaseLost
	}
	return nil
}

func validRuntimeStartOwner(owner string) bool {
	return owner != "" && len(owner) <= 128 && owner == strings.TrimSpace(owner) &&
		!strings.ContainsAny(owner, "\x00\r\n\t ")
}

func validRuntimeStartLease(l RuntimeStartLease) bool {
	_, outboxErr := uuid.Parse(l.OutboxID)
	_, runErr := uuid.Parse(l.RunID)
	_, intentErr := uuid.Parse(l.RunIntentID)
	return outboxErr == nil && runErr == nil && intentErr == nil &&
		l.TenantID != "" && l.TenantID == strings.TrimSpace(l.TenantID) &&
		strings.HasPrefix(l.RequestDigest, "sha256:") &&
		len(l.RequestDigest) == len("sha256:")+64 &&
		l.WorkflowID == "agent-run/v1/"+l.RunID &&
		validRuntimeStartOwner(l.Owner) &&
		l.Attempt >= 1 && l.Attempt <= maxRuntimeStartAttempts
}

// AcceptedDecisionStartDelivered is only the local delivery fact. The caller
// must independently inspect the matching Temporal Workflow type/queue/history;
// a legacy probe's delivered row never constitutes a business start.
func (s *Store) AcceptedDecisionStartDelivered(ctx context.Context, ref run.AcceptedDecisionRef) (bool, error) {
	if s == nil || s.pool == nil || ref.Validate() != nil {
		return false, ErrInvalidRuntimeStartLease
	}
	r, _, o, err := s.runIntentRelations()
	if err != nil {
		return false, err
	}
	var delivered bool
	err = s.pool.QueryRow(ctx, fmt.Sprintf(`
        SELECT o.delivered_at IS NOT NULL
        FROM %s r JOIN %s o ON o.aggregate_id=r.run_id AND o.tenant_id=r.tenant_id
        WHERE r.tenant_id=$1 AND r.run_id=$2::uuid AND r.run_intent_id=$3::uuid
          AND r.source_request_digest=$4 AND r.workflow_id=$5 AND o.event_type='RUN_START_REQUESTED'
          AND o.payload->>'tenant_id'=r.tenant_id
          AND o.payload->>'run_id'=r.run_id::text AND o.payload->>'run_intent_id'=r.run_intent_id::text
          AND o.payload->>'request_digest'=r.source_request_digest AND o.payload->>'workflow_id'=r.workflow_id
    `, r, o), ref.TenantID, ref.RunID, ref.RunIntentID, ref.RequestDigest, ref.WorkflowID).Scan(&delivered)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, run.ErrRepositoryUnavailable
	}
	return delivered, nil
}
