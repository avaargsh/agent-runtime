package postgres

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// VerifyWorkspaceCheckpointFactCatalogForTest rehearses the existing
// immutable fact trigger and structure attestation. It is not a production
// startup gate or a database privilege attestation.
func VerifyWorkspaceCheckpointFactCatalogForTest(ctx context.Context, pool *pgxpool.Pool) error {
	return verifyWorkspaceCheckpointCatalog(ctx, pool)
}
