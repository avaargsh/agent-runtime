package postgres

import (
	"context"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// GetMetadataDecisionAuthorityReadOnly binds role attestation and the
// observation to the same database connection and read-only transaction.
// The caller must authenticate its Decision peer and pin the tenant first.
// It is not an atomic effect-time fence or ACP enrollment authorization.
func (s *Store) GetMetadataDecisionAuthorityReadOnly(ctx context.Context, tenant, runID, invocationID string) (run.MetadataDecisionAuthority, error) {
	var empty run.MetadataDecisionAuthority
	if s == nil || s.pool == nil || ctx == nil || ctx.Err() != nil {
		return empty, run.ErrRepositoryUnavailable
	}
	if tenant == "" || len(tenant) > 128 {
		return empty, run.ErrDecisionPreparationDenied
	}
	for _, value := range []string{runID, invocationID} {
		id, err := uuid.Parse(value)
		if err != nil || id.String() != value {
			return empty, run.ErrDecisionPreparationDenied
		}
	}
	rel, err := s.checkpointRelations()
	if err != nil {
		return empty, run.ErrRepositoryUnavailable
	}
	schema := s.pool.Config().ConnConfig.RuntimeParams["search_path"]
	if schema == "" {
		schema = "public"
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return empty, run.ErrRepositoryUnavailable
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	if !verifyAuthorityReadOnlyRoleQuery(ctx, tx, schema, decisionAuthorityReadRelations(), true) {
		return empty, run.ErrRepositoryUnavailable
	}
	a, readErr := readBusinessDecisionAuthority(ctx, tx, rel, tenant, runID, invocationID, false, true)
	if !verifyAuthorityReadOnlyRoleQuery(ctx, tx, schema, decisionAuthorityReadRelations(), true) || ctx.Err() != nil {
		return empty, run.ErrRepositoryUnavailable
	}
	if readErr != nil {
		return empty, readErr
	}
	if err := tx.Commit(ctx); err != nil {
		return empty, run.ErrRepositoryUnavailable
	}
	return run.MetadataDecisionAuthority(a), nil
}
