package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/jackc/pgx/v5"
)

// ReserveDisposableModelObservation persists a one-shot marker before a
// separately authorized disposable fixed-model call. True means this
// transaction committed a new marker, not permission to perform inference.
// False means no new marker; a lost ACK or prior marker must never be
// reclaimed. Only the existing opt-in Worker fixture calls this method.
func (s *Store) ReserveDisposableModelObservation(ctx context.Context, cp run.CodingCheckpoint) (bool, error) {
	if !validModelCheckpoint(cp) {
		return false, ErrModelReceiptDenied
	}
	runs, outbox, checkpoints, receipts, err := s.modelReceiptRelations()
	if err != nil {
		return false, err
	}
	requests := s.modelRequestRelation()
	tx, err := s.beginCancellationFencedObservation(ctx)
	if err != nil {
		return false, run.ErrRepositoryUnavailable
	}
	defer tx.Rollback(context.WithoutCancel(ctx))

	// Lock the Run before checking for a receipt in a separate statement.
	// Existing receipt writes share this same lock. This serializes the
	// reservation with receipt creation and avoids a stale statement snapshot.
	var lockedRun string
	err = tx.QueryRow(ctx, fmt.Sprintf(`
		SELECT r.run_id::text FROM %s c
		JOIN %s r ON r.tenant_id=c.tenant_id AND r.run_id=c.run_id
		WHERE %s AND r.status='QUEUED' FOR UPDATE OF r
	`, checkpoints, runs, fmt.Sprintf(modelReceiptBinding, outbox)), modelReceiptArgs(cp)...).Scan(&lockedRun)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrModelReceiptDenied
	}
	if err != nil {
		return false, run.ErrRepositoryUnavailable
	}
	if lockedRun != cp.RunID {
		return false, ErrModelReceiptDenied
	}
	// Read cancellation after acquiring the Run lock, in a fresh statement.
	// Cancellation writers share this lock; a committed request fences new
	// reservations but does not establish that a prior provider call stopped.
	_, cancellations := s.codingCancelRelations()
	var cancelled bool
	if err := tx.QueryRow(ctx, fmt.Sprintf("SELECT EXISTS (SELECT 1 FROM %s WHERE run_id=$1::uuid)", cancellations), lockedRun).Scan(&cancelled); err != nil {
		return false, run.ErrRepositoryUnavailable
	}
	if cancelled {
		return false, ErrModelReceiptDenied
	}
	tag, err := tx.Exec(ctx, fmt.Sprintf(`
		INSERT INTO %s (run_id, request_profile)
		SELECT $1::uuid,'fixed-greeting/v1'
		WHERE NOT EXISTS (SELECT 1 FROM %s WHERE run_id=$1::uuid)
		ON CONFLICT (run_id) DO NOTHING
	`, requests, receipts), lockedRun)
	if err != nil {
		return false, run.ErrRepositoryUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return false, run.ErrRepositoryUnavailable
	}
	return tag.RowsAffected() == 1, nil
}

func (s *Store) modelRequestRelation() string {
	schema := s.pool.Config().ConnConfig.RuntimeParams["search_path"]
	if schema == "" {
		schema = "public"
	}
	return pgx.Identifier{schema, "runtime_coding_model_requests"}.Sanitize()
}
