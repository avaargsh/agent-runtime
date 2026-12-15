package postgres

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/avaargsh/agent-runtime/internal/contextdata"
	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/jackc/pgx/v5"
)

// workspaceCheckpointRelation pins the registered checkpoint table to the same
// validated startup schema as the Run and Attempt authority. It never creates
// tables on demand. A successful schema migration and catalog attestation must
// precede any production caller.
func (s *Store) workspaceCheckpointRelation() (string, error) {
	if _, _, _, _, err := s.harnessRelations(); err != nil {
		return "", run.ErrRepositoryUnavailable
	}
	schema := s.pool.Config().ConnConfig.RuntimeParams["search_path"]
	if schema == "" {
		schema = "public"
	}
	return pgx.Identifier{schema, "runtime_workspace_checkpoints"}.Sanitize(), nil
}

// SaveWorkspaceCheckpoint records one immutable artifact observation per Turn.
// The caller must authenticate the Temporal execution and independently
// authorize the current ACP observation before invoking this internal Store
// API. The record is derived here; a caller cannot submit an arbitrary digest
// record. This is not a tool permit or a remote authorization fence. A commit
// error is indeterminate to the caller until reconciled, never a new effect.
func (s *Store) SaveWorkspaceCheckpoint(ctx context.Context, scope contextdata.WorkspaceCheckpointScope, executionID string, expected contextdata.ExpectedWorkspaceArtifact, reference, inline []byte) error {
	if ctx == nil {
		return run.ErrRepositoryUnavailable
	}
	table, err := s.workspaceCheckpointRelation()
	if err != nil {
		return err
	}
	record, err := contextdata.BuildWorkspaceCheckpoint(scope, expected, reference, inline)
	if err != nil {
		return err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return run.ErrRepositoryUnavailable
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	if err := s.lockWorkspaceCheckpointScope(ctx, tx, scope, executionID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, fmt.Sprintf(`INSERT INTO %s (turn_id,checkpoint)
		VALUES ($1::uuid,$2) ON CONFLICT (turn_id) DO NOTHING`, table), scope.Security.TurnID(), record); err != nil {
		return run.ErrRepositoryUnavailable
	}
	persisted, err := readWorkspaceCheckpointRecord(ctx, tx, table, scope.Security.TurnID())
	if err != nil {
		return err
	}
	if !bytes.Equal(record, persisted) {
		return contextdata.ErrInvalidWorkspaceContext
	}
	if err := tx.Commit(ctx); err != nil {
		return run.ErrRepositoryUnavailable
	}
	return nil
}

// RecoverWorkspaceCheckpoint reads, but never creates or updates, the
// immutable record for the current Turn. A missing record or changed
// observation fails closed. Return content only after the locally fenced
// transaction commits. Remote revocation and effect-time checks remain the
// responsibility of their respective owning authorities.
func (s *Store) RecoverWorkspaceCheckpoint(ctx context.Context, scope contextdata.WorkspaceCheckpointScope, executionID string, expected contextdata.ExpectedWorkspaceArtifact, reference, inline []byte) (contextdata.VerifiedWorkspaceInline, error) {
	var empty contextdata.VerifiedWorkspaceInline
	if ctx == nil {
		return empty, run.ErrRepositoryUnavailable
	}
	table, err := s.workspaceCheckpointRelation()
	if err != nil {
		return empty, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return empty, run.ErrRepositoryUnavailable
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	if err := s.lockWorkspaceCheckpointScope(ctx, tx, scope, executionID); err != nil {
		return empty, err
	}
	record, err := readWorkspaceCheckpointRecord(ctx, tx, table, scope.Security.TurnID())
	if err != nil {
		return empty, err
	}
	verified, err := contextdata.RecoverWorkspaceCheckpoint(scope, expected, record, reference, inline)
	if err != nil {
		return empty, err
	}
	if err := tx.Commit(ctx); err != nil {
		return empty, run.ErrRepositoryUnavailable
	}
	return verified, nil
}

// table is an internal sanitized identifier, not a user-controlled selector.
// Bound the returned bytes even if a malformed row somehow exists.
func readWorkspaceCheckpointRecord(ctx context.Context, tx pgx.Tx, table, turnID string) ([]byte, error) {
	var record []byte
	err := tx.QueryRow(ctx, fmt.Sprintf(`SELECT checkpoint FROM %s WHERE turn_id=$1::uuid
		AND octet_length(checkpoint) BETWEEN 1 AND 1024`, table), turnID).Scan(&record)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, contextdata.ErrInvalidWorkspaceContext
	}
	if err != nil {
		return nil, run.ErrRepositoryUnavailable
	}
	if err := contextdata.ValidateWorkspaceCheckpointRecord(record); err != nil {
		return nil, err
	}
	return record, nil
}
