package postgres

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// VerifyWorkspaceCheckpointFactCatalogForTest rehearses the existing
// immutable fact trigger and structure attestation used at migration startup.
// The test export does not attest database privileges.
func VerifyWorkspaceCheckpointFactCatalogForTest(ctx context.Context, pool *pgxpool.Pool) error {
	return verifyWorkspaceCheckpointCatalog(ctx, pool)
}

// VerifyWorkspaceCheckpointReadOnlyRoleForTest exercises the existing
// relation-scoped read-only role verifier. This is not a production listener
// or a writer/Store transaction privilege attestation.
func VerifyWorkspaceCheckpointReadOnlyRoleForTest(ctx context.Context, pool *pgxpool.Pool) bool {
	return New(pool).verifyAuthorityReadOnlyRole(ctx, []string{"runtime_workspace_checkpoints"})
}
