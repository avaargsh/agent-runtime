package postgres

import "context"

// verifyWorkspaceCheckpointCatalog is a candidate attestor, not yet wired
// to startup or a registered migration. Reuse the immutable fact trigger
// verifier and the same structural checks used for Coding facts.
func verifyWorkspaceCheckpointCatalog(ctx context.Context, db harnessCatalogReader) error {
	if err := verifyDecisionFactCatalog(ctx, db, "runtime_workspace_checkpoints", "runtime_workspace_checkpoint"); err != nil {
		return err
	}
	return verifyFactCatalogStructure(ctx, db, "Workspace checkpoint", []factCatalogRelation{
		{
			table: "runtime_workspace_checkpoints",
			columns: []factCatalogColumn{
				{"turn_id", "uuid", ""},
				{"checkpoint", "bytea", ""},
			},
			checks: []factCatalogCheck{
				{"runtime_workspace_checkpoints_checkpoint_check", []string{
					"octet_lengthcheckpoint>=1ANDoctet_lengthcheckpoint<=1024",
					"octet_lengthcheckpointBETWEEN1AND1024",
				}},
			},
			keys: []factCatalogKey{
				{"runtime_workspace_checkpoints_pkey", "p", "turn_id", "", ""},
				{"runtime_workspace_checkpoints_turn_id_fkey", "f", "turn_id", "runtime_decision_turns", "turn_id"},
			},
		},
	})
}
