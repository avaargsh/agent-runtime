package postgres

import (
	"context"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.up.sql
var migrationFiles embed.FS

const (
	initialSchemaVersion int64 = 1
	migrationLockKey     int64 = 0x41525452554E
	runStartEventType          = "RUN_START_REQUESTED"
)

type Store struct {
	pool *pgxpool.Pool
}

func New(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

func (s *Store) Migrate(ctx context.Context) error {
	if s == nil || s.pool == nil {
		return errors.New("PostgreSQL pool is unavailable")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin migration transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", migrationLockKey); err != nil {
		return fmt.Errorf("lock schema migrations: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS runtime_schema_migrations (
			version BIGINT PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)
	`); err != nil {
		return fmt.Errorf("create schema migration ledger: %w", err)
	}

	var applied bool
	if err := tx.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = $1)",
		initialSchemaVersion,
	).Scan(&applied); err != nil {
		return fmt.Errorf("read schema migration ledger: %w", err)
	}
	if !applied {
		script, err := migrationFiles.ReadFile("migrations/0001_runtime_runs.up.sql")
		if err != nil {
			return fmt.Errorf("read initial schema migration: %w", err)
		}
		if _, err := tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply initial schema migration: %w", err)
		}
		if _, err := tx.Exec(ctx,
			"INSERT INTO runtime_schema_migrations (version) VALUES ($1)",
			initialSchemaVersion,
		); err != nil {
			return fmt.Errorf("record initial schema migration: %w", err)
		}
	}

	// Migration v2 is additive and supports already-populated development DBs.
	var v2Applied bool
	if err := tx.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = 2)",
	).Scan(&v2Applied); err != nil {
		return fmt.Errorf("read ACP binding migration ledger: %w", err)
	}
	if !v2Applied {
		script, err := migrationFiles.ReadFile("migrations/0002_acp_run_intent.up.sql")
		if err != nil {
			return fmt.Errorf("read ACP migration: %w", err)
		}
		if _, err := tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply ACP migration: %w", err)
		}
		if _, err := tx.Exec(ctx,
			"INSERT INTO runtime_schema_migrations (version) VALUES (2)",
		); err != nil {
			return fmt.Errorf("record ACP migration: %w", err)
		}
	}
	// Migration v3 adds Runtime-owned TurnIntent / Proposal state and its
	// append-only event outbox under the same advisory-locked transaction.
	var v3Applied bool
	if err := tx.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = 3)",
	).Scan(&v3Applied); err != nil {
		return fmt.Errorf("read Runtime Proposal migration ledger: %w", err)
	}
	if !v3Applied {
		script, err := migrationFiles.ReadFile("migrations/0003_runtime_proposals.up.sql")
		if err != nil {
			return fmt.Errorf("read Runtime Proposal migration: %w", err)
		}
		if _, err := tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply Runtime Proposal migration: %w", err)
		}
		if _, err := tx.Exec(ctx,
			"INSERT INTO runtime_schema_migrations (version) VALUES (3)",
		); err != nil {
			return fmt.Errorf("record Runtime Proposal migration: %w", err)
		}
	}
	// Migration v4 adds the append-only Runtime security audit archive and
	// durable versioned circuit-breaker state. It remains separate from the
	// execution outbox, which is a delivery mechanism.
	var v4Applied bool
	if err := tx.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = 4)",
	).Scan(&v4Applied); err != nil {
		return fmt.Errorf("read Runtime security migration ledger: %w", err)
	}
	if !v4Applied {
		script, err := migrationFiles.ReadFile("migrations/0004_runtime_security.up.sql")
		if err != nil {
			return fmt.Errorf("read Runtime security migration: %w", err)
		}
		if _, err := tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply Runtime security migration: %w", err)
		}
		if _, err := tx.Exec(ctx,
			"INSERT INTO runtime_schema_migrations (version) VALUES (4)",
		); err != nil {
			return fmt.Errorf("record Runtime security migration: %w", err)
		}
	}
	// Migration v5 installs TRUNCATE protection for previously migrated v4
	// databases. The original v4 script must remain unchanged.
	var v5Applied bool
	if err := tx.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = 5)",
	).Scan(&v5Applied); err != nil {
		return fmt.Errorf("read Runtime audit TRUNCATE migration ledger: %w", err)
	}
	if !v5Applied {
		script, err := migrationFiles.ReadFile("migrations/0005_runtime_security_audit_truncate.up.sql")
		if err != nil {
			return fmt.Errorf("read Runtime audit TRUNCATE migration: %w", err)
		}
		if _, err := tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply Runtime audit TRUNCATE migration: %w", err)
		}
		if _, err := tx.Exec(ctx,
			"INSERT INTO runtime_schema_migrations (version) VALUES (5)",
		); err != nil {
			return fmt.Errorf("record Runtime audit TRUNCATE migration: %w", err)
		}
	}
	// v6 introduces durable, bounded claim leases for ACP-sourced Temporal
	// Start Outbox events. Earlier applied migration files stay unchanged.
	var v6Applied bool
	if err := tx.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = 6)",
	).Scan(&v6Applied); err != nil {
		return fmt.Errorf("read Runtime start Outbox migration ledger: %w", err)
	}
	if !v6Applied {
		script, err := migrationFiles.ReadFile("migrations/0006_runtime_start_outbox_leases.up.sql")
		if err != nil {
			return fmt.Errorf("read Runtime start Outbox migration: %w", err)
		}
		if _, err := tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply Runtime start Outbox migration: %w", err)
		}
		if _, err := tx.Exec(ctx,
			"INSERT INTO runtime_schema_migrations (version) VALUES (6)",
		); err != nil {
			return fmt.Errorf("record Runtime start Outbox migration: %w", err)
		}
	}
	// v7 adds immutable ACP principal-context evidence. Historical Runs
	// remain without snapshots and must be blocked from execution dispatch.
	var v7Applied bool
	if err := tx.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = 7)",
	).Scan(&v7Applied); err != nil {
		return fmt.Errorf("read Runtime principal migration ledger: %w", err)
	}
	if !v7Applied {
		script, err := migrationFiles.ReadFile("migrations/0007_runtime_principal_snapshot.up.sql")
		if err != nil {
			return fmt.Errorf("read Runtime principal migration: %w", err)
		}
		if _, err := tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply Runtime principal migration: %w", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO runtime_schema_migrations (version) VALUES (7)"); err != nil {
			return fmt.Errorf("record Runtime principal migration: %w", err)
		}
	}
	// v8 binds one server-assigned Temporal execution to durable
	// Runtime-owned Attempt/Turn identities; legacy Runs are unaffected.
	var v8Applied bool
	if err := tx.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = 8)",
	).Scan(&v8Applied); err != nil {
		return fmt.Errorf("read Runtime Temporal identity migration ledger: %w", err)
	}
	if !v8Applied {
		script, err := migrationFiles.ReadFile("migrations/0008_runtime_temporal_execution_identity.up.sql")
		if err != nil {
			return fmt.Errorf("read Runtime Temporal identity migration: %w", err)
		}
		if _, err := tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply Runtime Temporal identity migration: %w", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO runtime_schema_migrations (version) VALUES (8)"); err != nil {
			return fmt.Errorf("record Runtime Temporal identity migration: %w", err)
		}
	}
	// V9 adds the immutable ACP Harness session creation claim/UNKNOWN fence.
	// Never rewrite already-applied schema migrations.
	var v9Applied bool
	if err := tx.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = 9)",
	).Scan(&v9Applied); err != nil {
		return fmt.Errorf("read Runtime Harness migration ledger: %w", err)
	}
	if !v9Applied {
		script, err := migrationFiles.ReadFile("migrations/0009_runtime_harness_session_claims.up.sql")
		if err != nil {
			return fmt.Errorf("read Runtime Harness migration: %w", err)
		}
		if _, err := tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply Runtime Harness migration: %w", err)
		}
		if _, err := tx.Exec(ctx,
			"INSERT INTO runtime_schema_migrations (version) VALUES (9)",
		); err != nil {
			return fmt.Errorf("record Runtime Harness migration: %w", err)
		}
	}
	// Attest the actual v9 protections even if the ledger already says
	// applied. A disabled/replaced trigger must fail migration/startup closed.
	if err := verifyHarnessClaimCatalog(ctx, tx); err != nil {
		return err
	}
	// v10 protects the ACP-accepted binding at the ordinary SQL write boundary.
	var v10Applied bool
	if err := tx.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = 10)",
	).Scan(&v10Applied); err != nil {
		return fmt.Errorf("read immutable Run binding migration ledger: %w", err)
	}
	if !v10Applied {
		script, err := migrationFiles.ReadFile("migrations/0010_immutable_acp_run_binding.up.sql")
		if err != nil {
			return fmt.Errorf("read immutable Run binding migration: %w", err)
		}
		if _, err := tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply immutable Run binding migration: %w", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO runtime_schema_migrations (version) VALUES (10)"); err != nil {
			return fmt.Errorf("record immutable Run binding migration: %w", err)
		}
	}
	if err := verifyACPBindingCatalog(ctx, tx); err != nil {
		return err
	}
	// v11 is additive; accepted Runs are never backfilled with preparation
	// evidence. Only the trusted business Activity may create a checkpoint.
	var v11Applied bool
	if err := tx.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = 11)",
	).Scan(&v11Applied); err != nil {
		return fmt.Errorf("read decision checkpoint migration ledger: %w", err)
	}
	if !v11Applied {
		script, err := migrationFiles.ReadFile("migrations/0011_runtime_decision_checkpoint.up.sql")
		if err != nil {
			return fmt.Errorf("read decision checkpoint migration: %w", err)
		}
		if _, err := tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply decision checkpoint migration: %w", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO runtime_schema_migrations (version) VALUES (11)"); err != nil {
			return fmt.Errorf("record decision checkpoint migration: %w", err)
		}
	}
	if err := verifyDecisionCheckpointCatalog(ctx, tx); err != nil {
		return err
	}
	// v12 records local Decision acceptance without changing immutable v11.
	var v12Applied bool
	if err := tx.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = 12)",
	).Scan(&v12Applied); err != nil {
		return fmt.Errorf("read decision acceptance migration ledger: %w", err)
	}
	if !v12Applied {
		script, err := migrationFiles.ReadFile("migrations/0012_runtime_decision_acceptance.up.sql")
		if err != nil {
			return fmt.Errorf("read decision acceptance migration: %w", err)
		}
		if _, err := tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply decision acceptance migration: %w", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO runtime_schema_migrations (version) VALUES (12)"); err != nil {
			return fmt.Errorf("record decision acceptance migration: %w", err)
		}
	}
	if err := verifyDecisionAcceptanceCatalog(ctx, tx); err != nil {
		return err
	}
	// v13 records generation-one authority only for newly created Attempts.
	// No historical Attempt is backfilled or promoted by this migration.
	var v13Applied bool
	if err := tx.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = 13)",
	).Scan(&v13Applied); err != nil {
		return fmt.Errorf("read current Attempt migration ledger: %w", err)
	}
	if !v13Applied {
		script, err := migrationFiles.ReadFile("migrations/0013_runtime_current_attempts.up.sql")
		if err != nil {
			return fmt.Errorf("read current Attempt migration: %w", err)
		}
		if _, err := tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply current Attempt migration: %w", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO runtime_schema_migrations (version) VALUES (13)"); err != nil {
			return fmt.Errorf("record current Attempt migration: %w", err)
		}
	}
	if err := verifyCurrentAttemptCatalog(ctx, tx); err != nil {
		return err
	}
	// v14 enforces the supported breaker state machine at the database write
	// boundary. Existing v4 schema and durable breaker rows are not rewritten.
	var v14Applied bool
	if err := tx.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = 14)",
	).Scan(&v14Applied); err != nil {
		return fmt.Errorf("read circuit breaker transition migration ledger: %w", err)
	}
	if !v14Applied {
		script, err := migrationFiles.ReadFile("migrations/0014_runtime_circuit_breaker_transition_guard.up.sql")
		if err != nil {
			return fmt.Errorf("read circuit breaker transition migration: %w", err)
		}
		if _, err := tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply circuit breaker transition migration: %w", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO runtime_schema_migrations (version) VALUES (14)"); err != nil {
			return fmt.Errorf("record circuit breaker transition migration: %w", err)
		}
	}
	// v15 replaces the transition function body to tolerate PostgreSQL's
	// microsecond timestamp precision on HALF_OPEN recovery failure. The v14
	// trigger remains attached to the same function OID.
	var v15Applied bool
	if err := tx.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = 15)",
	).Scan(&v15Applied); err != nil {
		return fmt.Errorf("read circuit breaker reopen precision migration ledger: %w", err)
	}
	if !v15Applied {
		script, err := migrationFiles.ReadFile("migrations/0015_runtime_circuit_breaker_reopen_precision.up.sql")
		if err != nil {
			return fmt.Errorf("read circuit breaker reopen precision migration: %w", err)
		}
		if _, err := tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply circuit breaker reopen precision migration: %w", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO runtime_schema_migrations (version) VALUES (15)"); err != nil {
			return fmt.Errorf("record circuit breaker reopen precision migration: %w", err)
		}
	}
	// v16 prevents ordinary writers from resetting durable breaker identity
	// by deleting rows or truncating the table. v14/v15 transition semantics
	// remain unchanged.
	var v16Applied bool
	if err := tx.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = 16)",
	).Scan(&v16Applied); err != nil {
		return fmt.Errorf("read circuit breaker retention migration ledger: %w", err)
	}
	if !v16Applied {
		script, err := migrationFiles.ReadFile("migrations/0016_runtime_circuit_breaker_retention_guard.up.sql")
		if err != nil {
			return fmt.Errorf("read circuit breaker retention migration: %w", err)
		}
		if _, err := tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply circuit breaker retention migration: %w", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO runtime_schema_migrations (version) VALUES (16)"); err != nil {
			return fmt.Errorf("record circuit breaker retention migration: %w", err)
		}
	}
	var v17Applied bool
	if err := tx.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = 17)",
	).Scan(&v17Applied); err != nil {
		return fmt.Errorf("read Coding checkpoint migration ledger: %w", err)
	}
	if !v17Applied {
		script, err := migrationFiles.ReadFile("migrations/0017_runtime_coding_checkpoint.up.sql")
		if err != nil {
			return fmt.Errorf("read Coding checkpoint migration: %w", err)
		}
		if _, err := tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply Coding checkpoint migration: %w", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO runtime_schema_migrations (version) VALUES (17)"); err != nil {
			return fmt.Errorf("record Coding checkpoint migration: %w", err)
		}
	}
	var v18Applied bool
	if err := tx.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = 18)",
	).Scan(&v18Applied); err != nil {
		return fmt.Errorf("read Coding cancellation request migration ledger: %w", err)
	}
	if !v18Applied {
		script, err := migrationFiles.ReadFile("migrations/0018_runtime_coding_cancel_request.up.sql")
		if err != nil {
			return fmt.Errorf("read Coding cancellation request migration: %w", err)
		}
		if _, err := tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply Coding cancellation request migration: %w", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO runtime_schema_migrations (version) VALUES (18)"); err != nil {
			return fmt.Errorf("record Coding cancellation request migration: %w", err)
		}
	}
	var v19Applied bool
	if err := tx.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = 19)",
	).Scan(&v19Applied); err != nil {
		return fmt.Errorf("read pre-bind Coding cancellation request migration ledger: %w", err)
	}
	if !v19Applied {
		script, err := migrationFiles.ReadFile("migrations/0019_runtime_prebind_coding_cancel_request.up.sql")
		if err != nil {
			return fmt.Errorf("read pre-bind Coding cancellation request migration: %w", err)
		}
		if _, err := tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply pre-bind Coding cancellation request migration: %w", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO runtime_schema_migrations (version) VALUES (19)"); err != nil {
			return fmt.Errorf("record pre-bind Coding cancellation request migration: %w", err)
		}
	}
	var v20Applied bool
	if err := tx.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = 20)",
	).Scan(&v20Applied); err != nil {
		return fmt.Errorf("read Coding model receipt migration ledger: %w", err)
	}
	if !v20Applied {
		script, err := migrationFiles.ReadFile("migrations/0020_runtime_coding_model_receipt.up.sql")
		if err != nil {
			return fmt.Errorf("read Coding model receipt migration: %w", err)
		}
		if _, err := tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply Coding model receipt migration: %w", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO runtime_schema_migrations (version) VALUES (20)"); err != nil {
			return fmt.Errorf("record Coding model receipt migration: %w", err)
		}
	}
	if err := verifyDecisionFactCatalog(ctx, tx, "runtime_coding_model_receipts", "runtime_coding_model_receipt"); err != nil {
		return err
	}
	var v21Applied bool
	if err := tx.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = 21)",
	).Scan(&v21Applied); err != nil {
		return fmt.Errorf("read Coding model request migration ledger: %w", err)
	}
	if !v21Applied {
		script, err := migrationFiles.ReadFile("migrations/0021_runtime_coding_model_request.up.sql")
		if err != nil {
			return fmt.Errorf("read Coding model request migration: %w", err)
		}
		if _, err := tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply Coding model request migration: %w", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO runtime_schema_migrations (version) VALUES (21)"); err != nil {
			return fmt.Errorf("record Coding model request migration: %w", err)
		}
	}
	if err := verifyDecisionFactCatalog(ctx, tx, "runtime_coding_model_requests", "runtime_coding_model_request"); err != nil {
		return err
	}
	var v22Applied bool
	if err := tx.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = 22)",
	).Scan(&v22Applied); err != nil {
		return fmt.Errorf("read Coding Issue observation migration ledger: %w", err)
	}
	if !v22Applied {
		script, err := migrationFiles.ReadFile("migrations/0022_runtime_coding_issue_observation.up.sql")
		if err != nil {
			return fmt.Errorf("read Coding Issue observation migration: %w", err)
		}
		if _, err := tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply Coding Issue observation migration: %w", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO runtime_schema_migrations (version) VALUES (22)"); err != nil {
			return fmt.Errorf("record Coding Issue observation migration: %w", err)
		}
	}
	if err := verifyDecisionFactCatalog(ctx, tx, "runtime_coding_issue_requests", "runtime_coding_issue_request"); err != nil {
		return err
	}
	if err := verifyDecisionFactCatalog(ctx, tx, "runtime_coding_issue_receipts", "runtime_coding_issue_receipt"); err != nil {
		return err
	}
	// Applied Coding migrations do not prove the immutable fact triggers
	// are still enabled and bound to the expected function. Re-attest on
	// every startup, including already-migrated databases.
	if err := verifyDecisionFactCatalog(ctx, tx, "runtime_coding_checkpoints", "runtime_coding_checkpoint"); err != nil {
		return err
	}
	if err := verifyDecisionFactCatalog(ctx, tx, "runtime_coding_cancel_requests", "runtime_coding_cancel_request"); err != nil {
		return err
	}
	// The immutable Coding tables also require their exact v17-v22 column,
	// CHECK and key bindings, not only enabled mutation triggers.
	if err := verifyCodingStructure(ctx, tx); err != nil {
		return err
	}
	if err := verifyCircuitBreakerTransitionCatalog(ctx, tx); err != nil {
		return err
	}
	var v23Applied bool
	if err := tx.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = 23)",
	).Scan(&v23Applied); err != nil {
		return fmt.Errorf("read Runtime start profile migration ledger: %w", err)
	}
	if !v23Applied {
		script, err := migrationFiles.ReadFile("migrations/0023_runtime_start_profile.up.sql")
		if err != nil {
			return fmt.Errorf("read Runtime start profile migration: %w", err)
		}
		if _, err := tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply Runtime start profile migration: %w", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO runtime_schema_migrations (version) VALUES (23)"); err != nil {
			return fmt.Errorf("record Runtime start profile migration: %w", err)
		}
	}
	if err := verifyRuntimeStartProfileCatalog(ctx, tx); err != nil {
		return err
	}
	var v24Applied bool
	if err := tx.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = 24)",
	).Scan(&v24Applied); err != nil {
		return fmt.Errorf("read Workspace checkpoint migration ledger: %w", err)
	}
	if !v24Applied {
		script, err := migrationFiles.ReadFile("migrations/0024_runtime_workspace_checkpoint.up.sql")
		if err != nil {
			return fmt.Errorf("read Workspace checkpoint migration: %w", err)
		}
		if _, err := tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply Workspace checkpoint migration: %w", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO runtime_schema_migrations (version) VALUES (24)"); err != nil {
			return fmt.Errorf("record Workspace checkpoint migration: %w", err)
		}
	}
	// An applied ledger entry is not proof that the fact remains protected.
	if err := verifyWorkspaceCheckpointCatalog(ctx, tx); err != nil {
		return err
	}
	var v25Applied bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM runtime_schema_migrations WHERE version = 25)").Scan(&v25Applied); err != nil {
		return err
	}
	if !v25Applied {
		script, err := migrationFiles.ReadFile("migrations/0025_runtime_known_read_result.up.sql")
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, string(script)); err != nil {
			return fmt.Errorf("apply known read result migration: %w", err)
		}
		if _, err = tx.Exec(ctx, "INSERT INTO runtime_schema_migrations (version) VALUES (25)"); err != nil {
			return err
		}
	}
	if err := verifyKnownReadResultCatalog(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit schema migration: %w", err)
	}
	return nil
}

func (s *Store) CreateOrGet(ctx context.Context, candidate run.Run) (run.Run, bool, error) {
	if s == nil || s.pool == nil {
		return run.Run{}, false, errors.New("PostgreSQL pool is unavailable")
	}
	if err := validateCandidate(candidate); err != nil {
		return run.Run{}, false, err
	}
	runTable, _, outboxTable, err := s.runIntentRelations()
	if err != nil {
		return run.Run{}, false, err
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return run.Run{}, false, fmt.Errorf("begin Run transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	inserted, err := scanRun(tx.QueryRow(ctx, fmt.Sprintf(`
		INSERT INTO %s (
			run_id, tenant_id, agent_id, agent_release_id, session_id,
			idempotency_key, request_digest, workflow_id, status, input,
			created_at, updated_at
		)
		VALUES (
			$1::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11, $11
		)
		ON CONFLICT (tenant_id, idempotency_key) DO NOTHING
		RETURNING
			run_id::text, tenant_id, agent_id, agent_release_id, session_id,
			idempotency_key, request_digest, workflow_id, status, input,
			created_at, updated_at
	`, runTable),
		candidate.ID,
		candidate.TenantID,
		candidate.AgentID,
		candidate.AgentReleaseID,
		candidate.SessionID,
		candidate.IdempotencyKey,
		candidate.RequestDigest,
		candidate.WorkflowID,
		string(candidate.Status),
		string(candidate.Input),
		candidate.CreatedAt,
	))
	if err == nil {
		payload, marshalErr := json.Marshal(struct {
			RunID      string `json:"run_id"`
			WorkflowID string `json:"workflow_id"`
		}{RunID: inserted.ID, WorkflowID: inserted.WorkflowID})
		if marshalErr != nil {
			return run.Run{}, false, fmt.Errorf("marshal Run start outbox payload: %w", marshalErr)
		}
		if _, err := tx.Exec(ctx, fmt.Sprintf(`
			INSERT INTO %s (
				outbox_id, tenant_id, aggregate_id, event_type, payload,
				created_at, available_at
			)
			VALUES ($1::uuid, $2, $3::uuid, $4, $5::jsonb, $6, $6)
		`, outboxTable),
			uuid.NewString(),
			inserted.TenantID,
			inserted.ID,
			runStartEventType,
			string(payload),
			inserted.CreatedAt,
		); err != nil {
			return run.Run{}, false, fmt.Errorf("insert Run start outbox record: %w", err)
		}
		if err := tx.Commit(ctx); err != nil {
			return run.Run{}, false, fmt.Errorf("commit Run and start outbox: %w", err)
		}
		return inserted, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return run.Run{}, false, fmt.Errorf("insert Run: %w", err)
	}

	existing, err := scanRun(tx.QueryRow(ctx, fmt.Sprintf(`
		SELECT
			run_id::text, tenant_id, agent_id, agent_release_id, session_id,
			idempotency_key, request_digest, workflow_id, status, input,
			created_at, updated_at
		FROM %s
		WHERE tenant_id = $1 AND idempotency_key = $2
		FOR UPDATE
	`, runTable), candidate.TenantID, candidate.IdempotencyKey))
	if err != nil {
		return run.Run{}, false, fmt.Errorf("load existing idempotent Run: %w", err)
	}
	if existing.RequestDigest != candidate.RequestDigest {
		return run.Run{}, false, run.ErrIdempotencyConflict
	}
	if err := tx.Commit(ctx); err != nil {
		return run.Run{}, false, fmt.Errorf("commit idempotent Run lookup: %w", err)
	}
	return existing, false, nil
}

func validateCandidate(candidate run.Run) error {
	if _, err := uuid.Parse(candidate.ID); err != nil {
		return fmt.Errorf("%w: Run ID must be a UUID", run.ErrInvalidRequest)
	}
	if candidate.WorkflowID != run.WorkflowIDPrefix+candidate.ID {
		return fmt.Errorf("%w: Workflow ID must be derived from Run ID", run.ErrInvalidRequest)
	}
	if candidate.TenantID == "" || candidate.AgentID == "" ||
		candidate.AgentReleaseID == "" || candidate.SessionID == "" ||
		candidate.IdempotencyKey == "" || candidate.Status != run.StatusQueued {
		return fmt.Errorf("%w: incomplete Run candidate", run.ErrInvalidRequest)
	}
	if len(candidate.RequestDigest) != 64 {
		return fmt.Errorf("%w: request digest must be a SHA-256 hex digest", run.ErrInvalidRequest)
	}
	if _, err := hex.DecodeString(candidate.RequestDigest); err != nil {
		return fmt.Errorf("%w: request digest must be a SHA-256 hex digest", run.ErrInvalidRequest)
	}
	var input map[string]any
	if err := json.Unmarshal(candidate.Input, &input); err != nil || input == nil {
		return fmt.Errorf("%w: Run input must be a JSON object", run.ErrInvalidRequest)
	}
	if candidate.CreatedAt.IsZero() {
		return fmt.Errorf("%w: Run creation timestamp is required", run.ErrInvalidRequest)
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRun(row rowScanner) (run.Run, error) {
	var result run.Run
	var status string
	var input []byte
	if err := row.Scan(
		&result.ID,
		&result.TenantID,
		&result.AgentID,
		&result.AgentReleaseID,
		&result.SessionID,
		&result.IdempotencyKey,
		&result.RequestDigest,
		&result.WorkflowID,
		&status,
		&input,
		&result.CreatedAt,
		&result.UpdatedAt,
	); err != nil {
		return run.Run{}, err
	}
	result.Status = run.Status(status)
	result.Input = append(json.RawMessage(nil), input...)
	return result, nil
}

var _ run.Repository = (*Store)(nil)
