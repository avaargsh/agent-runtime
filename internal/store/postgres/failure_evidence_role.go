package postgres

import (
	"context"
	"errors"
)

var ErrFailureEvidenceDBRoleNotReadOnly = errors.New("failure evidence database role is not least-privilege read-only")

// VerifyFailureEvidenceReadOnlyRole checks the live role; it rejects unless the current
// database identity can SELECT the exact authority relations and cannot
// mutate them, create objects in the schema/database, or elevate through role
// membership. It also rejects effective application-relation privileges and
// CREATE in other non-system schemas. This is not a complete routine or
// sequence privilege attestation. default_transaction_read_only is defense in depth, not the
// authorization boundary.
func (s *Store) VerifyFailureEvidenceReadOnlyRole(ctx context.Context) error {
	if s == nil || s.pool == nil || ctx == nil {
		return ErrFailureEvidenceDBRoleNotReadOnly
	}
	if _, _, _, _, err := s.harnessRelations(); err != nil {
		return ErrFailureEvidenceDBRoleNotReadOnly
	}
	schema := s.pool.Config().ConnConfig.RuntimeParams["search_path"]
	if schema == "" {
		schema = "public"
	}
	var valid bool
	err := s.pool.QueryRow(ctx, `
		WITH required(relname) AS (
			VALUES
				('runs'),
				('runtime_run_principal_snapshots'),
				('runtime_run_attempts'),
				('runtime_decision_turns'),
				('runtime_security_audit_events')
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
			session_user=current_user
			AND current_setting('search_path')=$1
			AND current_schema()=$1
			AND has_schema_privilege(current_user,$1,'USAGE')
			AND current_setting('default_transaction_read_only')='on'
			AND NOT has_schema_privilege(current_user,$1,'CREATE')
			AND NOT has_database_privilege(current_user,current_database(),'CREATE')
			AND NOT EXISTS (
				SELECT 1 FROM pg_catalog.pg_namespace n
				WHERE n.nspname<>$1
				  AND n.nspname NOT IN ('pg_catalog','information_schema')
				  AND n.nspname NOT LIKE 'pg_toast%'
				  AND n.nspname NOT LIKE 'pg_temp_%'
				  AND pg_catalog.has_schema_privilege(current_user,n.oid,'CREATE')
			)
			AND NOT EXISTS (
				SELECT 1 FROM pg_catalog.pg_class c
				JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
				WHERE n.nspname<>$1
				  AND n.nspname NOT IN ('pg_catalog','information_schema')
				  AND n.nspname NOT LIKE 'pg_toast%'
				  AND n.nspname NOT LIKE 'pg_temp_%'
				  AND c.relkind IN ('r','p','v','m','f')
				  AND (pg_catalog.has_table_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
				    OR pg_catalog.has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))
			)
			AND NOT EXISTS (
				SELECT 1 FROM pg_catalog.pg_class c
				JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
				WHERE n.nspname=$1 AND c.relkind IN ('r','p','v','m','f')
				  AND (pg_catalog.pg_has_role(current_user,c.relowner,'USAGE')
				    OR (c.relname NOT IN (SELECT relname FROM required)
				      AND (pg_catalog.has_table_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
				        OR pg_catalog.has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))))
			)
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
			AND (SELECT count(*) FROM persistent_tables)=5
			AND count(*)=5
			AND bool_and(
				has_table_privilege(current_user,format('%I.%I',$1,relname),'SELECT')
				AND NOT has_table_privilege(current_user,format('%I.%I',$1,relname),'INSERT')
				AND NOT has_table_privilege(current_user,format('%I.%I',$1,relname),'UPDATE')
				AND NOT has_table_privilege(current_user,format('%I.%I',$1,relname),'DELETE')
				AND NOT has_table_privilege(current_user,format('%I.%I',$1,relname),'TRUNCATE')
				AND NOT has_table_privilege(current_user,format('%I.%I',$1,relname),'REFERENCES')
				AND NOT has_table_privilege(current_user,format('%I.%I',$1,relname),'TRIGGER')
				AND NOT pg_catalog.has_any_column_privilege(current_user,format('%I.%I',$1,relname),'INSERT,UPDATE,REFERENCES')
				AND NOT has_table_privilege(current_user,format('%I.%I',$1,relname),'SELECT WITH GRANT OPTION')
			)
		FROM required
	`, schema).Scan(&valid)
	if err != nil || !valid {
		return ErrFailureEvidenceDBRoleNotReadOnly
	}
	return nil
}
