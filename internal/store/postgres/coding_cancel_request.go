package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var ErrCodingCancelRequestDenied = errors.New("Coding cancellation request denied or not recorded")

// CodingCancelRequest is the fact that a request was recorded. It is neither
// approval to dispatch a cancellation nor an observation of a terminal state.
type CodingCancelRequest struct {
	run.AcceptedCodingRef
	ExecutionID string
	RequestID   string
	RecordedAt  time.Time
}

// RecordPendingCodingCancelRequest stores a pre-bind request for a trusted
// caller that has already authorized cancellation. It never guesses an
// execution ID or changes the start outbox or business Run.
func (s *Store) RecordPendingCodingCancelRequest(ctx context.Context, ref run.AcceptedCodingRef, requestID string) (CodingCancelRequest, error) {
	if ref.Validate() != nil || !canonicalCancelID(requestID) {
		return CodingCancelRequest{}, ErrCodingCancelRequestDenied
	}
	runs, principals, _, err := s.runIntentRelations()
	if err != nil {
		return CodingCancelRequest{}, run.ErrRepositoryUnavailable
	}
	_, requests := s.codingCancelRelations()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return CodingCancelRequest{}, run.ErrRepositoryUnavailable
	}
	defer tx.Rollback(context.WithoutCancel(ctx))

	var input []byte
	err = tx.QueryRow(ctx, fmt.Sprintf(`
		SELECT r.input FROM %s r
		JOIN %s p ON p.tenant_id=r.tenant_id AND p.run_id=r.run_id
		WHERE r.tenant_id=$1 AND r.run_id=$2::uuid AND r.workflow_id=$3
		  AND r.run_intent_id=$4::uuid AND r.source_request_digest=$5 AND r.status='QUEUED'
		FOR SHARE OF r
	`, runs, principals), ref.TenantID, ref.RunID, ref.WorkflowID, ref.RunIntentID, ref.RequestDigest).Scan(&input)
	if errors.Is(err, pgx.ErrNoRows) {
		return CodingCancelRequest{}, ErrCodingCancelRequestDenied
	}
	if err != nil {
		return CodingCancelRequest{}, run.ErrRepositoryUnavailable
	}
	if _, _, err := run.DecodeDisposableIssueInput(input); err != nil {
		return CodingCancelRequest{}, ErrCodingCancelRequestDenied
	}
	_, err = tx.Exec(ctx, fmt.Sprintf(`
		INSERT INTO %s (run_id, request_id) VALUES ($1::uuid,$2::uuid)
		ON CONFLICT (run_id) DO NOTHING
	`, requests), ref.RunID, requestID)
	if err != nil {
		return CodingCancelRequest{}, run.ErrRepositoryUnavailable
	}
	got := CodingCancelRequest{AcceptedCodingRef: ref}
	err = tx.QueryRow(ctx, fmt.Sprintf(`
		SELECT request_id::text, recorded_at FROM %s WHERE run_id=$1::uuid
	`, requests), ref.RunID).Scan(&got.RequestID, &got.RecordedAt)
	if err != nil {
		return CodingCancelRequest{}, run.ErrRepositoryUnavailable
	}
	if got.RequestID != requestID {
		return CodingCancelRequest{}, ErrCodingCancelRequestDenied
	}
	if err := tx.Commit(ctx); err != nil {
		return CodingCancelRequest{}, run.ErrRepositoryUnavailable
	}
	return got, nil
}

// RecordCodingCancelRequest is an internal store operation, not an auth check.
// The caller must establish authorization before using this pre-effect lane.
// The first ID wins; only the same request for the exact binding can replay.
func (s *Store) RecordCodingCancelRequest(ctx context.Context, ref run.AcceptedCodingRef, executionID, requestID string) (CodingCancelRequest, error) {
	if ref.Validate() != nil || !canonicalCancelID(executionID) || !canonicalCancelID(requestID) {
		return CodingCancelRequest{}, ErrCodingCancelRequestDenied
	}
	runs, _, outbox, err := s.runIntentRelations()
	if err != nil {
		return CodingCancelRequest{}, run.ErrRepositoryUnavailable
	}
	checkpoints, requests := s.codingCancelRelations()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return CodingCancelRequest{}, run.ErrRepositoryUnavailable
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	_, err = tx.Exec(ctx, fmt.Sprintf(`
		INSERT INTO %s (run_id, request_id)
		SELECT c.run_id, $7::uuid FROM %s c
		JOIN %s r ON r.tenant_id=c.tenant_id AND r.run_id=c.run_id
		WHERE c.tenant_id=$1 AND c.run_id=$2::uuid AND c.workflow_id=$3
		  AND c.run_intent_id=$4::uuid AND c.request_digest=$5 AND c.execution_id=$6::uuid
		  AND r.status='QUEUED'
		FOR SHARE OF r
		ON CONFLICT (run_id) DO NOTHING
	`, requests, checkpoints, runs), ref.TenantID, ref.RunID, ref.WorkflowID, ref.RunIntentID, ref.RequestDigest, executionID, requestID)
	if err != nil {
		return CodingCancelRequest{}, run.ErrRepositoryUnavailable
	}
	got, err := readCodingCancelRequest(ctx, tx, checkpoints, requests, outbox, ref, executionID)
	if err != nil {
		return CodingCancelRequest{}, err
	}
	if got.RequestID != requestID {
		return CodingCancelRequest{}, ErrCodingCancelRequestDenied
	}
	if err := tx.Commit(ctx); err != nil {
		return CodingCancelRequest{}, run.ErrRepositoryUnavailable
	}
	return got, nil
}

// InspectCodingCancelRequest queries the original exact binding without
// modifying either the request or the business Run.
func (s *Store) InspectCodingCancelRequest(ctx context.Context, ref run.AcceptedCodingRef, executionID string) (CodingCancelRequest, error) {
	if ref.Validate() != nil || !canonicalCancelID(executionID) {
		return CodingCancelRequest{}, ErrCodingCancelRequestDenied
	}
	_, _, outbox, err := s.runIntentRelations()
	if err != nil {
		return CodingCancelRequest{}, run.ErrRepositoryUnavailable
	}
	checkpoints, requests := s.codingCancelRelations()
	return readCodingCancelRequest(ctx, s.pool, checkpoints, requests, outbox, ref, executionID)
}

func readCodingCancelRequest(ctx context.Context, q checkpointQueryer, checkpoints, requests, outbox string, ref run.AcceptedCodingRef, executionID string) (CodingCancelRequest, error) {
	got := CodingCancelRequest{AcceptedCodingRef: ref, ExecutionID: executionID}
	err := q.QueryRow(ctx, fmt.Sprintf(`
		SELECT q.request_id::text, q.recorded_at FROM %s q JOIN %s c USING (run_id)
		WHERE c.tenant_id=$1 AND c.run_id=$2::uuid AND c.workflow_id=$3
		  AND c.run_intent_id=$4::uuid AND c.request_digest=$5 AND c.execution_id=$6::uuid
		  AND EXISTS (SELECT 1 FROM %s o WHERE o.aggregate_id=c.run_id
		    AND o.event_type='RUN_START_REQUESTED' AND o.delivered_at IS NOT NULL)
	`, requests, checkpoints, outbox), ref.TenantID, ref.RunID, ref.WorkflowID, ref.RunIntentID, ref.RequestDigest, executionID).
		Scan(&got.RequestID, &got.RecordedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return CodingCancelRequest{}, ErrCodingCancelRequestDenied
	}
	if err != nil {
		return CodingCancelRequest{}, run.ErrRepositoryUnavailable
	}
	return got, nil
}

func (s *Store) codingCancelRelations() (string, string) {
	schema := s.pool.Config().ConnConfig.RuntimeParams["search_path"]
	if schema == "" {
		schema = "public"
	}
	return pgx.Identifier{schema, "runtime_coding_checkpoints"}.Sanitize(),
		pgx.Identifier{schema, "runtime_coding_cancel_requests"}.Sanitize()
}

// Cancellation writers lock the Run but only insert into the request table.
// The cancellation check after a Run lock wait needs a new statement snapshot.
// Repeatable read and serializable would retain the pre-wait snapshot.
func (s *Store) beginCancellationFencedObservation(ctx context.Context) (pgx.Tx, error) {
	return s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
}

func canonicalCancelID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id != uuid.Nil && id.String() == value
}
