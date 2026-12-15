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

var ErrIssueObservationDenied = errors.New("disposable Issue observation denied")

type IssueObservationState string

const (
	IssueObservationUnrecorded IssueObservationState = "UNRECORDED"
	IssueObservationUnknown    IssueObservationState = "UNKNOWN"
	IssueObservationRecorded   IssueObservationState = "RECORDED"
)

// IssueObservation binds the fixed read-only source to one immutable tool
// execution identity. The admitted digest is present even before reservation.
// UNKNOWN does not establish whether the provider was called. RECORDED is a
// trusted internal observation, not external attestation or a Guard permit.
type IssueObservation struct {
	State           IssueObservationState
	ToolExecutionID string
	IssueDigest     string
	ReservedAt      time.Time
	RecordedAt      time.Time
}

func (s *Store) issueObservationRelations() (string, string) {
	schema := s.pool.Config().ConnConfig.RuntimeParams["search_path"]
	if schema == "" {
		schema = "public"
	}
	return pgx.Identifier{schema, "runtime_coding_issue_requests"}.Sanitize(),
		pgx.Identifier{schema, "runtime_coding_issue_receipts"}.Sanitize()
}

// InspectDisposableIssueObservation reads the exact checkpoint, recovered
// model receipt, source input, tool reservation and receipt in one snapshot.
// It does not perform I/O with the external provider or authorize dispatch.
func (s *Store) InspectDisposableIssueObservation(ctx context.Context, cp run.CodingCheckpoint) (IssueObservation, error) {
	if !validModelCheckpoint(cp) {
		return IssueObservation{}, ErrIssueObservationDenied
	}
	if s == nil || s.pool == nil {
		return IssueObservation{}, run.ErrRepositoryUnavailable
	}
	return s.inspectIssueObservation(ctx, s.pool, cp)
}

func (s *Store) inspectIssueObservation(ctx context.Context, q checkpointQueryer, cp run.CodingCheckpoint) (IssueObservation, error) {
	runs, outbox, checkpoints, modelReceipts, err := s.modelReceiptRelations()
	if err != nil {
		return IssueObservation{}, err
	}
	requests, receipts := s.issueObservationRelations()
	var raw []byte
	var id, reservedDigest, observedDigest *string
	var reservedAt, recordedAt *time.Time
	err = q.QueryRow(ctx, fmt.Sprintf(`
		SELECT r.input, q.tool_execution_id::text,q.issue_digest,q.reserved_at,
		       m.issue_digest,m.recorded_at
		FROM %s c JOIN %s r ON r.tenant_id=c.tenant_id AND r.run_id=c.run_id
		JOIN %s model ON model.run_id=c.run_id
		LEFT JOIN %s q ON q.run_id=c.run_id
		LEFT JOIN %s m ON m.run_id=c.run_id
		WHERE %s
	`, checkpoints, runs, modelReceipts, requests, receipts, fmt.Sprintf(modelReceiptBinding, outbox)), modelReceiptArgs(cp)...).
		Scan(&raw, &id, &reservedDigest, &reservedAt, &observedDigest, &recordedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return IssueObservation{}, ErrIssueObservationDenied
	}
	if err != nil {
		return IssueObservation{}, run.ErrRepositoryUnavailable
	}
	issue, inputDigest, err := run.DecodeDisposableIssueInput(raw)
	if err != nil || inputDigest != cp.InputDigest {
		return IssueObservation{}, ErrIssueObservationDenied
	}
	got := IssueObservation{State: IssueObservationUnrecorded, IssueDigest: issue.IssueSnapshotDigest}
	if id == nil && reservedDigest == nil && reservedAt == nil && observedDigest == nil && recordedAt == nil {
		return got, nil
	}
	if id == nil || !canonicalCancelID(*id) || reservedDigest == nil || *reservedDigest != got.IssueDigest ||
		reservedAt == nil || reservedAt.IsZero() {
		return IssueObservation{}, run.ErrRepositoryUnavailable
	}
	got.State, got.ToolExecutionID, got.ReservedAt = IssueObservationUnknown, *id, *reservedAt
	if observedDigest == nil && recordedAt == nil {
		return got, nil
	}
	if observedDigest == nil || *observedDigest != got.IssueDigest || recordedAt == nil || recordedAt.IsZero() {
		return IssueObservation{}, run.ErrRepositoryUnavailable
	}
	got.State, got.RecordedAt = IssueObservationRecorded, *recordedAt
	return got, nil
}

// Lock the same Run row used by cancellation and model/turn writes. Check
// cancellation in a fresh statement after acquiring the lock, so an earlier
// committed cancellation cannot race a new reservation or receipt.
func (s *Store) lockIssueObservation(ctx context.Context, tx pgx.Tx, cp run.CodingCheckpoint) error {
	runs, outbox, checkpoints, modelReceipts, err := s.modelReceiptRelations()
	if err != nil {
		return err
	}
	rel, err := s.checkpointRelations()
	if err != nil {
		return run.ErrRepositoryUnavailable
	}
	var locked string
	err = tx.QueryRow(ctx, fmt.Sprintf(`
		SELECT r.run_id::text FROM %s c JOIN %s r ON r.tenant_id=c.tenant_id AND r.run_id=c.run_id
		JOIN %s m ON m.run_id=c.run_id
		JOIN %s b ON b.scope_kind='RUN' AND b.scope_id=r.run_id::text
		JOIN %s a ON a.tenant_id=c.tenant_id AND a.run_id=c.run_id AND a.attempt_id=c.attempt_id
		WHERE %s AND r.status='QUEUED'
		  AND b.state='CLOSED' AND b.epoch=1 AND b.version=1
		  AND a.generation=1 AND a.breaker_epoch=b.epoch
		FOR UPDATE OF r FOR SHARE OF b
	`, checkpoints, runs, modelReceipts, rel.breakers, rel.currentAttempts, fmt.Sprintf(modelReceiptBinding, outbox)), modelReceiptArgs(cp)...).Scan(&locked)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && locked != cp.RunID) {
		return ErrIssueObservationDenied
	}
	if err != nil {
		return run.ErrRepositoryUnavailable
	}
	_, cancellations := s.codingCancelRelations()
	var cancelled bool
	if err := tx.QueryRow(ctx, fmt.Sprintf("SELECT EXISTS (SELECT 1 FROM %s WHERE run_id=$1::uuid)", cancellations), cp.RunID).Scan(&cancelled); err != nil {
		return run.ErrRepositoryUnavailable
	}
	if cancelled {
		return ErrIssueObservationDenied
	}
	return nil
}

// ReserveDisposableIssueObservation returns true only to the transaction
// that commits the first reservation. A lost response is UNKNOWN, not
// permission to reclaim or dispatch. The caller must independently enforce
// current authority; this store method does not grant any capability.
func (s *Store) ReserveDisposableIssueObservation(ctx context.Context, cp run.CodingCheckpoint) (IssueObservation, bool, error) {
	if !validModelCheckpoint(cp) {
		return IssueObservation{}, false, ErrIssueObservationDenied
	}
	if s == nil || s.pool == nil {
		return IssueObservation{}, false, run.ErrRepositoryUnavailable
	}
	tx, err := s.beginCancellationFencedObservation(ctx)
	if err != nil {
		return IssueObservation{}, false, run.ErrRepositoryUnavailable
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	if err := s.lockIssueObservation(ctx, tx, cp); err != nil {
		return IssueObservation{}, false, err
	}
	got, err := s.inspectIssueObservation(ctx, tx, cp)
	if err != nil {
		return IssueObservation{}, false, err
	}
	if got.State != IssueObservationUnrecorded {
		return got, false, nil
	}
	id := uuid.NewString()
	requests, _ := s.issueObservationRelations()
	err = tx.QueryRow(ctx, fmt.Sprintf(`
		INSERT INTO %s (run_id,tool_execution_id,issue_digest)
		VALUES ($1::uuid,$2::uuid,$3) RETURNING reserved_at
	`, requests), cp.RunID, id, got.IssueDigest).Scan(&got.ReservedAt)
	if err != nil || tx.Commit(ctx) != nil {
		return IssueObservation{}, false, run.ErrRepositoryUnavailable
	}
	got.State, got.ToolExecutionID = IssueObservationUnknown, id
	return got, true, nil
}

// RecordDisposableIssueReceipt records an exact observation from the trusted
// fixture after current authority was rechecked. It requires the committed
// reservation and matching digest; identical replay preserves both timestamps.
func (s *Store) RecordDisposableIssueReceipt(ctx context.Context, cp run.CodingCheckpoint, toolExecutionID, issueDigest string) (IssueObservation, error) {
	if !validModelCheckpoint(cp) || !canonicalCancelID(toolExecutionID) {
		return IssueObservation{}, ErrIssueObservationDenied
	}
	if s == nil || s.pool == nil {
		return IssueObservation{}, run.ErrRepositoryUnavailable
	}
	tx, err := s.beginCancellationFencedObservation(ctx)
	if err != nil {
		return IssueObservation{}, run.ErrRepositoryUnavailable
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	if err := s.lockIssueObservation(ctx, tx, cp); err != nil {
		return IssueObservation{}, err
	}
	got, err := s.inspectIssueObservation(ctx, tx, cp)
	if err != nil {
		return IssueObservation{}, err
	}
	if got.State == IssueObservationUnrecorded || got.ToolExecutionID != toolExecutionID || got.IssueDigest != issueDigest {
		return IssueObservation{}, ErrIssueObservationDenied
	}
	if got.State == IssueObservationRecorded {
		return got, nil
	}
	_, receipts := s.issueObservationRelations()
	err = tx.QueryRow(ctx, fmt.Sprintf(`
		INSERT INTO %s (run_id,issue_digest)
		VALUES ($1::uuid,$2) RETURNING recorded_at
	`, receipts), cp.RunID, issueDigest).Scan(&got.RecordedAt)
	if err != nil || tx.Commit(ctx) != nil {
		return IssueObservation{}, run.ErrRepositoryUnavailable
	}
	got.State = IssueObservationRecorded
	return got, nil
}
