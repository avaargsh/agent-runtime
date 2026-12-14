package postgres

import (
	"context"

	"github.com/avaargsh/agent-runtime/internal/contextdata"
	"github.com/jackc/pgx/v5"
)

// LockWorkspaceCheckpointScopeForTest exposes only the internal transaction
// guard to the external PostgreSQL integration fixture.
func (s *Store) LockWorkspaceCheckpointScopeForTest(ctx context.Context, tx pgx.Tx, scope contextdata.WorkspaceCheckpointScope, executionID string) error {
	return s.lockWorkspaceCheckpointScope(ctx, tx, scope, executionID)
}
