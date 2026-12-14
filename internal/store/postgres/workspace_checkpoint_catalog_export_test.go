package postgres

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// VerifyWorkspaceCheckpointFactCatalogForTest rehearses the existing
// immutable fact trigger attestation; it is not a production startup gate
// or a complete relation, FK, CHECK or privilege attestation.
func VerifyWorkspaceCheckpointFactCatalogForTest(ctx context.Context, pool *pgxpool.Pool) error {
	return verifyDecisionFactCatalog(ctx, pool, "runtime_workspace_checkpoints", "runtime_workspace_checkpoint")
}
