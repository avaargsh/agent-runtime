package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// GetTrustedGuardExecutionAuthority returns the exact current Runtime
// Run/Attempt/Turn tuple requested by an authenticated Guard peer. The
// requested Turn ID is only a selector: it must be persisted under the
// current generation-one Attempt and be the highest persisted turn_index.
// All authority facts are read in one PostgreSQL MVCC statement.
func (s *Store) GetTrustedGuardExecutionAuthority(
	ctx context.Context, tenantID, runID, turnID string,
) (run.GuardExecutionAuthority, error) {
	var result run.GuardExecutionAuthority
	if s == nil || s.pool == nil || ctx == nil {
		return result, run.ErrRepositoryUnavailable
	}
	if tenantID == "" || len(tenantID) > 255 || !utf8.ValidString(tenantID) ||
		strings.TrimSpace(tenantID) != tenantID || strings.ContainsAny(tenantID, "\x00\r\n\t") {
		return result, run.ErrGuardExecutionAuthorityDenied
	}
	for _, value := range []string{runID, turnID} {
		id, err := uuid.Parse(value)
		if err != nil || id.String() != value {
			return result, run.ErrGuardExecutionAuthorityDenied
		}
	}
	rel, err := s.checkpointRelations()
	if err != nil {
		return result, run.ErrRepositoryUnavailable
	}
	return readGuardExecutionAuthority(ctx, s.pool, rel, tenantID, runID, turnID)
}

// readGuardExecutionAuthority shares the existing identity-only projection
// with callers that already own a transaction. It acquires no locks itself.
func readGuardExecutionAuthority(ctx context.Context, q checkpointQueryer, rel checkpointRelations, tenantID, runID, turnID string) (run.GuardExecutionAuthority, error) {
	var result run.GuardExecutionAuthority
	err := q.QueryRow(ctx, fmt.Sprintf(`
		SELECT r.tenant_id, r.run_id::text, r.agent_id, r.agent_release_id,
		       r.session_id, r.workflow_id, a.temporal_execution_id::text,
		       a.run_attempt_id::text, t.turn_id::text, t.invocation_id::text,
		       t.turn_index, current_attempt.generation, current_attempt.breaker_epoch,
		       r.status, b.state, b.epoch, b.version
		FROM %s r
		JOIN %s p
		  ON p.tenant_id=r.tenant_id AND p.run_id=r.run_id
		 AND p.snapshot_version='acp-principal/v1'
		JOIN %s current_attempt
		  ON current_attempt.tenant_id=r.tenant_id AND current_attempt.run_id=r.run_id
		 AND current_attempt.generation=1 AND current_attempt.breaker_epoch=1
		JOIN %s a
		  ON a.tenant_id=current_attempt.tenant_id AND a.run_id=current_attempt.run_id
		 AND a.run_attempt_id=current_attempt.attempt_id AND a.workflow_id=r.workflow_id
		JOIN %s t
		  ON t.tenant_id=a.tenant_id AND t.run_id=a.run_id
		 AND t.run_attempt_id=a.run_attempt_id AND t.turn_id=$3::uuid
		 AND t.invocation_id=t.turn_id
		JOIN %s b
		  ON b.scope_kind='RUN' AND b.scope_id=r.run_id::text
		WHERE r.tenant_id=$1 AND r.run_id=$2::uuid
		  AND r.run_intent_id IS NOT NULL AND r.source_request_digest IS NOT NULL
		  AND r.status='RUNNING'
		  AND b.state='CLOSED' AND b.epoch=current_attempt.breaker_epoch AND b.version=1
		  AND NOT EXISTS (
		    SELECT 1 FROM %s other_attempt
		    WHERE other_attempt.tenant_id=a.tenant_id AND other_attempt.run_id=a.run_id
		      AND other_attempt.run_attempt_id<>a.run_attempt_id
		  )
		  AND NOT EXISTS (
		    SELECT 1 FROM %s newer_turn
		    WHERE newer_turn.tenant_id=t.tenant_id AND newer_turn.run_id=t.run_id
		      AND newer_turn.run_attempt_id=t.run_attempt_id
		      AND newer_turn.turn_index>t.turn_index
		  )
	`, rel.runs, rel.principals, rel.currentAttempts, rel.attempts,
		rel.turns, rel.breakers, rel.attempts, rel.turns),
		tenantID, runID, turnID,
	).Scan(
		&result.TenantID, &result.RunID, &result.AgentID, &result.AgentReleaseID,
		&result.SessionID, &result.WorkflowID, &result.TemporalExecutionID,
		&result.RunAttemptID, &result.TurnID, &result.InvocationID,
		&result.TurnIndex, &result.AttemptGeneration, &result.AttemptBreakerEpoch,
		&result.Status, &result.BreakerState, &result.BreakerEpoch, &result.BreakerVersion,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return run.GuardExecutionAuthority{}, run.ErrGuardExecutionAuthorityDenied
	}
	if err != nil {
		return run.GuardExecutionAuthority{}, run.ErrRepositoryUnavailable
	}
	result.SchemaVersion = run.GuardExecutionAuthoritySchema
	if result.Validate() != nil || result.TenantID != tenantID ||
		result.RunID != runID || result.TurnID != turnID {
		return run.GuardExecutionAuthority{}, run.ErrGuardExecutionAuthorityDenied
	}
	return result, nil
}

var ErrGuardAuthorityDBRoleNotReadOnly = errors.New("Guard authority database role is not least-privilege read-only")

// VerifyGuardExecutionAuthorityReadOnlyRole fails startup unless the current
// database identity can SELECT the exact authority relations and cannot
// mutate them, create objects in the schema/database, or elevate through role
// membership. default_transaction_read_only is defense in depth, not the
// authorization boundary.
func (s *Store) VerifyGuardExecutionAuthorityReadOnlyRole(ctx context.Context) error {
	if !s.verifyAuthorityReadOnlyRole(ctx, []string{
		"runs", "runtime_run_principal_snapshots", "runtime_run_attempts",
		"runtime_current_attempts", "runtime_decision_turns", "runtime_circuit_breakers",
	}) {
		return ErrGuardAuthorityDBRoleNotReadOnly
	}
	return nil
}

// Both dedicated authority listeners use the same schema and role checks;
// only their exact required relation sets differ.
func (s *Store) verifyAuthorityReadOnlyRole(ctx context.Context, required []string) bool {
	if s == nil || s.pool == nil || ctx == nil || len(required) == 0 {
		return false
	}
	if _, _, _, _, err := s.harnessRelations(); err != nil {
		return false
	}
	schema := s.pool.Config().ConnConfig.RuntimeParams["search_path"]
	if schema == "" {
		schema = "public"
	}
	return verifyAuthorityReadOnlyRoleQuery(ctx, s.pool, schema, required, false)
}

// verifyAuthorityReadOnlyRoleQuery is shared by startup checks and the
// Metadata observation transaction. Metadata additionally requires the
// actual transaction to be read-only and the login role to remain current.
func verifyAuthorityReadOnlyRoleQuery(ctx context.Context, q checkpointQueryer, schema string, required []string, requireReadOnlyTransaction bool) bool {
	if ctx == nil || len(required) == 0 {
		return false
	}
	var valid bool
	err := q.QueryRow(ctx, `
		WITH required(relname) AS (
			SELECT unnest($2::text[])
		),
		persistent_tables AS (
			SELECT c.relname
			FROM pg_catalog.pg_class c
			JOIN pg_catalog.pg_namespace ns ON ns.oid=c.relnamespace
			WHERE ns.nspname=$1
			  AND c.relname IN (SELECT relname FROM required)
			  AND c.relkind='r' AND c.relpersistence='p'
		)
		SELECT
			current_setting('search_path')=$1
			AND current_schema()=$1
			AND has_schema_privilege(current_user,$1,'USAGE')
			AND current_setting('default_transaction_read_only')='on'
			AND (NOT $3::boolean OR (session_user=current_user AND current_setting('transaction_read_only')='on'))
			AND NOT has_schema_privilege(current_user,$1,'CREATE')
			AND NOT has_database_privilege(current_user,current_database(),'CREATE')
			AND NOT EXISTS (
				SELECT 1 FROM pg_roles db_role
				WHERE db_role.rolname=current_user
				  AND (db_role.rolsuper OR db_role.rolcreatedb OR db_role.rolcreaterole OR db_role.rolreplication OR db_role.rolbypassrls)
			)
			AND NOT EXISTS (
				SELECT 1 FROM pg_roles granted_role
				WHERE granted_role.rolname<>current_user
				  AND pg_has_role(current_user,granted_role.rolname,'MEMBER')
			)
			AND (SELECT count(*) FROM persistent_tables)=cardinality($2::text[])
			AND count(*)=cardinality($2::text[])
			AND bool_and(
				has_table_privilege(current_user,format('%I.%I',$1,relname),'SELECT')
				AND NOT has_table_privilege(current_user,format('%I.%I',$1,relname),'INSERT')
				AND NOT has_table_privilege(current_user,format('%I.%I',$1,relname),'UPDATE')
				AND NOT has_table_privilege(current_user,format('%I.%I',$1,relname),'DELETE')
				AND NOT has_table_privilege(current_user,format('%I.%I',$1,relname),'TRUNCATE')
				AND NOT has_table_privilege(current_user,format('%I.%I',$1,relname),'REFERENCES')
				AND NOT has_table_privilege(current_user,format('%I.%I',$1,relname),'TRIGGER')
				-- Table-level ACL checks alone do not detect column grants.
				AND NOT has_any_column_privilege(current_user,format('%I.%I',$1,relname),'INSERT,UPDATE,REFERENCES')
			)
		FROM required
	`, schema, required, requireReadOnlyTransaction).Scan(&valid)
	return err == nil && valid
}
