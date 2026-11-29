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

// RecordCodingCancelRequest is an internal store operation, not an auth check.
// The caller must establish authorization before using this pre-effect lane.
// The first ID wins; only the same request for the exact binding can replay.
func (s *Store) RecordCodingCancelRequest(ctx context.Context, ref run.AcceptedCodingRef, executionID, requestID string) (CodingCancelRequest, error) {
	if ref.Validate() != nil || !canonicalCancelID(executionID) || !canonicalCancelID(requestID) {
		return CodingCancelRequest{}, ErrCodingCancelRequestDenied
	}
	runs, _, _, err := s.runIntentRelations()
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
	got, err := readCodingCancelRequest(ctx, tx, checkpoints, requests, ref, executionID)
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
	if _, _, _, err := s.runIntentRelations(); err != nil {
		return CodingCancelRequest{}, run.ErrRepositoryUnavailable
	}
	checkpoints, requests := s.codingCancelRelations()
	return readCodingCancelRequest(ctx, s.pool, checkpoints, requests, ref, executionID)
}

func readCodingCancelRequest(ctx context.Context, q checkpointQueryer, checkpoints, requests string, ref run.AcceptedCodingRef, executionID string) (CodingCancelRequest, error) {
	got := CodingCancelRequest{AcceptedCodingRef: ref, ExecutionID: executionID}
	err := q.QueryRow(ctx, fmt.Sprintf(`
		SELECT q.request_id::text, q.recorded_at FROM %s q JOIN %s c USING (run_id)
		WHERE c.tenant_id=$1 AND c.run_id=$2::uuid AND c.workflow_id=$3
		  AND c.run_intent_id=$4::uuid AND c.request_digest=$5 AND c.execution_id=$6::uuid
	`, requests, checkpoints), ref.TenantID, ref.RunID, ref.WorkflowID, ref.RunIntentID, ref.RequestDigest, executionID).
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

func canonicalCancelID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id != uuid.Nil && id.String() == value
}
