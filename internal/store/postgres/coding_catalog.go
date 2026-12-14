package postgres

import (
	"context"
	"fmt"
	"strings"
)

type factCatalogColumn struct{ name, typ, defaultExpr string }
type factCatalogCheck struct {
	name    string
	allowed []string
}
type factCatalogKey struct{ name, kind, local, target, remote string }
type factCatalogRelation struct {
	table   string
	columns []factCatalogColumn
	checks  []factCatalogCheck
	keys    []factCatalogKey
}

// verifyCodingStructure attests the v17-v22 immutable Coding facts after
// migration, even when their migration ledger entries already exist. It
// detects accidental/unauthorized DDL drift; a privileged DDL owner still
// remains outside this runtime's trust boundary.
func verifyCodingStructure(ctx context.Context, db harnessCatalogReader) error {
	specs := []factCatalogRelation{
		{
			table: "runtime_coding_checkpoints",
			columns: []factCatalogColumn{
				{"run_id", "uuid", ""},
				{"tenant_id", "text", ""},
				{"run_intent_id", "uuid", ""},
				{"request_digest", "text", ""},
				{"workflow_id", "text", ""},
				{"execution_id", "uuid", ""},
				{"attempt_id", "uuid", ""},
				{"turn_id", "uuid", ""},
				{"input_digest", "text", ""},
				{"policy_revision", "text", ""},
				{"config_digest", "text", ""},
				{"created_at", "timestamp with time zone", "clock_timestamp()"},
			},
			checks: []factCatalogCheck{
				{"runtime_coding_checkpoints_request_digest_check", []string{"request_digest~'^sha256:[0-9a-f]{64}$'"}},
				{"runtime_coding_checkpoints_workflow_id_check", []string{"workflow_id='agent-run/v1/'||run_id"}},
				{"runtime_coding_checkpoints_input_digest_check", []string{"input_digest~'^sha256:[0-9a-f]{64}$'"}},
				{"runtime_coding_checkpoints_policy_revision_check", []string{
					"lengthpolicy_revision>=1ANDlengthpolicy_revision<=255",
					"lengthpolicy_revisionBETWEEN1AND255",
				}},
				{"runtime_coding_checkpoints_config_digest_check", []string{"config_digest~'^sha256:[0-9a-f]{64}$'"}},
			},
			keys: []factCatalogKey{
				{"runtime_coding_checkpoints_pkey", "p", "run_id", "", ""},
				{"runtime_coding_checkpoints_run_intent_id_key", "u", "run_intent_id", "", ""},
				{"runtime_coding_checkpoints_turn_id_key", "u", "turn_id", "", ""},
				{"runtime_coding_checkpoints_tenant_id_run_id_fkey", "f", "tenant_id,run_id", "runs", "tenant_id,run_id"},
				{"runtime_coding_checkpoints_tenant_id_run_id_attempt_id_fkey", "f", "tenant_id,run_id,attempt_id", "runtime_run_attempts", "tenant_id,run_id,run_attempt_id"},
				{"runtime_coding_checkpoints_turn_id_fkey", "f", "turn_id", "runtime_decision_turns", "turn_id"},
			},
		},
		{
			table: "runtime_coding_cancel_requests",
			columns: []factCatalogColumn{
				{"run_id", "uuid", ""},
				{"request_id", "uuid", ""},
				{"recorded_at", "timestamp with time zone", "clock_timestamp()"},
			},
			checks: []factCatalogCheck{
				{"runtime_coding_cancel_requests_request_id_check", []string{"request_id<>'00000000-0000-0000-0000-000000000000'"}},
			},
			keys: []factCatalogKey{
				{"runtime_coding_cancel_requests_pkey", "p", "run_id", "", ""},
				// v19 intentionally replaces the v18 checkpoint FK: requests may
				// precede the first checkpoint but must still bind a real Run.
				{"runtime_coding_cancel_requests_run_id_fkey", "f", "run_id", "runs", "run_id"},
			},
		},
		{
			table: "runtime_coding_model_receipts",
			columns: []factCatalogColumn{
				{"run_id", "uuid", ""},
				{"output_sha256", "text", ""},
				{"output_tokens", "integer", ""},
				{"recorded_at", "timestamp with time zone", "clock_timestamp()"},
			},
			checks: []factCatalogCheck{
				{"runtime_coding_model_receipts_output_sha256_check", []string{"output_sha256~'^[0-9a-f]{64}$'"}},
				{"runtime_coding_model_receipts_output_tokens_check", []string{"output_tokens>=1ANDoutput_tokens<=24", "output_tokensBETWEEN1AND24"}},
			},
			keys: []factCatalogKey{
				{"runtime_coding_model_receipts_pkey", "p", "run_id", "", ""},
				{"runtime_coding_model_receipts_run_id_fkey", "f", "run_id", "runtime_coding_checkpoints", "run_id"},
			},
		},
		{
			table: "runtime_coding_model_requests",
			columns: []factCatalogColumn{
				{"run_id", "uuid", ""},
				{"request_profile", "text", ""},
				{"recorded_at", "timestamp with time zone", "clock_timestamp()"},
			},
			checks: []factCatalogCheck{
				{"runtime_coding_model_requests_request_profile_check", []string{"request_profile='fixed-greeting/v1'"}},
			},
			keys: []factCatalogKey{
				{"runtime_coding_model_requests_pkey", "p", "run_id", "", ""},
				{"runtime_coding_model_requests_run_id_fkey", "f", "run_id", "runtime_coding_checkpoints", "run_id"},
			},
		},
		{
			table: "runtime_coding_issue_requests",
			columns: []factCatalogColumn{
				{"run_id", "uuid", ""},
				{"tool_execution_id", "uuid", ""},
				{"issue_digest", "text", ""},
				{"reserved_at", "timestamp with time zone", "clock_timestamp()"},
			},
			checks: []factCatalogCheck{
				{"runtime_coding_issue_requests_tool_execution_id_check", []string{"tool_execution_id<>'00000000-0000-0000-0000-000000000000'"}},
				{"runtime_coding_issue_requests_issue_digest_check", []string{"issue_digest~'^sha256:[0-9a-f]{64}$'"}},
			},
			keys: []factCatalogKey{
				{"runtime_coding_issue_requests_pkey", "p", "run_id", "", ""},
				{"runtime_coding_issue_requests_tool_execution_id_key", "u", "tool_execution_id", "", ""},
				{"runtime_coding_issue_requests_run_id_issue_digest_key", "u", "run_id,issue_digest", "", ""},
				{"runtime_coding_issue_requests_run_id_fkey", "f", "run_id", "runtime_coding_model_receipts", "run_id"},
			},
		},
		{
			table: "runtime_coding_issue_receipts",
			columns: []factCatalogColumn{
				{"run_id", "uuid", ""},
				{"issue_digest", "text", ""},
				{"recorded_at", "timestamp with time zone", "clock_timestamp()"},
			},
			checks: []factCatalogCheck{
				{"runtime_coding_issue_receipts_issue_digest_check", []string{"issue_digest~'^sha256:[0-9a-f]{64}$'"}},
			},
			keys: []factCatalogKey{
				{"runtime_coding_issue_receipts_pkey", "p", "run_id", "", ""},
				{"runtime_coding_issue_receipts_run_id_issue_digest_fkey", "f", "run_id,issue_digest", "runtime_coding_issue_requests", "run_id,issue_digest"},
			},
		},
	}
	return verifyFactCatalogStructure(ctx, db, "Coding", specs)
}

// verifyFactCatalogStructure reuses the existing Coding relation checks for
// immutable fact tables. It attests structure, not authorization or DDL ownership.
func verifyFactCatalogStructure(ctx context.Context, db harnessCatalogReader, domain string, specs []factCatalogRelation) error {
	for _, spec := range specs {
		var columnCount, checkCount, keyCount int
		err := db.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM pg_catalog.pg_attribute a
			 WHERE a.attrelid=pg_catalog.to_regclass(pg_catalog.format('%I.%I',current_schema(),$1::text))
			 AND a.attnum>0 AND NOT a.attisdropped),
			(SELECT count(*) FROM pg_catalog.pg_constraint c
			 WHERE c.conrelid=pg_catalog.to_regclass(pg_catalog.format('%I.%I',current_schema(),$1::text))
			 AND c.contype='c'),
			(SELECT count(*) FROM pg_catalog.pg_constraint c
			 WHERE c.conrelid=pg_catalog.to_regclass(pg_catalog.format('%I.%I',current_schema(),$1::text))
			 AND c.contype IN ('p','u','f'))`, spec.table).Scan(&columnCount, &checkCount, &keyCount)
		if err != nil {
			return fmt.Errorf("verify %s fact schema counts %s: %w", domain, spec.table, err)
		}
		if columnCount != len(spec.columns) || checkCount != len(spec.checks) || keyCount != len(spec.keys) {
			return fmt.Errorf("%s fact schema drift %s: columns=%d checks=%d keys=%d", domain, spec.table, columnCount, checkCount, keyCount)
		}
		for _, c := range spec.columns {
			var valid bool
			err := db.QueryRow(ctx, `SELECT EXISTS (
				SELECT 1 FROM pg_catalog.pg_attribute a
				JOIN pg_catalog.pg_class r ON r.oid=a.attrelid
				JOIN pg_catalog.pg_namespace ns ON ns.oid=r.relnamespace
				LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid=r.oid AND d.adnum=a.attnum
				WHERE ns.nspname=current_schema() AND r.relname=$1
				  AND r.relkind='r' AND r.relpersistence='p'
				  AND a.attname=$2 AND a.attnum>0 AND NOT a.attisdropped
				  AND a.atttypid=pg_catalog.to_regtype($3) AND a.attnotnull
				  AND a.attgenerated='' AND a.attidentity=''
				  AND (CASE WHEN $4::text<>''
					THEN a.atthasdef AND pg_catalog.pg_get_expr(d.adbin,d.adrelid)=$4::text
					ELSE NOT a.atthasdef END)
			)`, spec.table, c.name, c.typ, c.defaultExpr).Scan(&valid)
			if err != nil {
				return fmt.Errorf("verify %s column %s.%s: %w", domain, spec.table, c.name, err)
			}
			if !valid {
				return fmt.Errorf("%s column drift: %s.%s", domain, spec.table, c.name)
			}
		}
		// Match the complete normalized predicates instead of assuming a
		// PostgreSQL-generated CHECK constraint name. Column-level CHECKs
		// may be assigned different names when referencing multiple columns.
		var sources []string
		err = db.QueryRow(ctx, `SELECT pg_catalog.array_agg(pg_catalog.pg_get_expr(c.conbin,c.conrelid) ORDER BY c.conname)
			FROM pg_catalog.pg_constraint c
			WHERE c.conrelid=pg_catalog.to_regclass(pg_catalog.format('%I.%I',current_schema(),$1::text))
			  AND c.contype='c' AND c.convalidated
			  AND NOT c.condeferrable AND NOT c.condeferred AND c.conislocal`, spec.table).Scan(&sources)
		if err != nil {
			return fmt.Errorf("read %s CHECK catalog %s: %w", domain, spec.table, err)
		}
		if len(sources) != len(spec.checks) {
			return fmt.Errorf("%s CHECK catalog drift %s: count=%d", domain, spec.table, len(sources))
		}
		used := make([]bool, len(sources))
		for _, c := range spec.checks {
			found := false
			for i, source := range sources {
				if used[i] {
					continue
				}
				normalized := normalizeCodingCheckExpression(source)
				for _, expected := range c.allowed {
					if normalized == expected {
						used[i] = true
						found = true
						break
					}
				}
				if found {
					break
				}
			}
			if !found {
				return fmt.Errorf("%s CHECK drift: %s.%s", domain, spec.table, c.name)
			}
		}
		for _, k := range spec.keys {
			var valid bool
			err := db.QueryRow(ctx, `SELECT EXISTS (
				SELECT 1 FROM pg_catalog.pg_constraint c
				JOIN pg_catalog.pg_class r ON r.oid=c.conrelid
				JOIN pg_catalog.pg_namespace ns ON ns.oid=r.relnamespace
				WHERE ns.nspname=current_schema() AND r.relname=$1
				  AND r.relkind='r' AND r.relpersistence='p'
				  AND c.conname=$2 AND c.contype=$3 AND c.convalidated
				  AND NOT c.condeferrable AND NOT c.condeferred AND c.conislocal
				  AND c.conkey=(
					SELECT pg_catalog.array_agg(a.attnum ORDER BY names.pos)::smallint[]
					FROM pg_catalog.unnest(pg_catalog.string_to_array($4,',')) WITH ORDINALITY names(name,pos)
					JOIN pg_catalog.pg_attribute a ON a.attrelid=r.oid
					  AND a.attname=names.name AND NOT a.attisdropped
				  )
				  AND ((
					c.contype IN ('p','u') AND c.confrelid=0 AND EXISTS (
						SELECT 1 FROM pg_catalog.pg_index i WHERE i.indexrelid=c.conindid
						AND i.indrelid=r.oid AND i.indisvalid AND i.indisready
						AND i.indislive AND i.indisunique AND i.indimmediate
						AND i.indisprimary=(c.contype='p')
						AND i.indpred IS NULL AND i.indexprs IS NULL
					)
				  ) OR (
					c.contype='f' AND c.confrelid=pg_catalog.to_regclass(
					  pg_catalog.format('%I.%I',current_schema(),$5::text))
					AND c.confkey=(
						SELECT pg_catalog.array_agg(a.attnum ORDER BY names.pos)::smallint[]
						FROM pg_catalog.unnest(pg_catalog.string_to_array($6,',')) WITH ORDINALITY names(name,pos)
						JOIN pg_catalog.pg_attribute a ON a.attrelid=c.confrelid
						  AND a.attname=names.name AND NOT a.attisdropped
					)
					AND c.confupdtype='a' AND c.confdeltype='r' AND c.confmatchtype='s'
					-- A validated FK can still have disabled or replica-only
					-- referential-integrity triggers. Attest the complete
					-- four-trigger set on both ordinary, nonpartitioned tables.
					AND (
						SELECT count(*)=4
						  AND count(*) FILTER (WHERE tg.tgisinternal AND tg.tgenabled IN ('O','A')
						    AND NOT tg.tgdeferrable AND NOT tg.tginitdeferred
						    AND fn.pronamespace='pg_catalog'::regnamespace)=4
						  AND count(*) FILTER (WHERE tg.tgrelid=c.conrelid AND tg.tgtype=5
						    AND fn.proname='RI_FKey_check_ins')=1
						  AND count(*) FILTER (WHERE tg.tgrelid=c.conrelid AND tg.tgtype=17
						    AND fn.proname='RI_FKey_check_upd')=1
						  AND count(*) FILTER (WHERE tg.tgrelid=c.confrelid AND tg.tgtype=9
						    AND fn.proname='RI_FKey_restrict_del')=1
						  AND count(*) FILTER (WHERE tg.tgrelid=c.confrelid AND tg.tgtype=17
						    AND fn.proname='RI_FKey_noaction_upd')=1
						FROM pg_catalog.pg_trigger tg
						JOIN pg_catalog.pg_proc fn ON fn.oid=tg.tgfoid
						WHERE tg.tgconstraint=c.oid
					)
				  ))
			)`, spec.table, k.name, k.kind, k.local, k.target, k.remote).Scan(&valid)
			if err != nil {
				return fmt.Errorf("verify %s key %s.%s: %w", domain, spec.table, k.name, err)
			}
			if !valid {
				return fmt.Errorf("%s key drift: %s.%s", domain, spec.table, k.name)
			}
		}
	}
	return nil
}

// normalizeCodingCheckExpression removes PostgreSQL deparser formatting
// only outside single-quoted literals. The expected expressions are fixed,
// simple predicates, not arbitrary SQL; preserving literal bytes prevents
// broadened regex classes or changed identity prefixes from matching.
func normalizeCodingCheckExpression(source string) string {
	replacer := strings.NewReplacer("(", "", ")", "", " ", "", "\n", "", "\t", "", "\r", "", "::text", "", "::uuid", "")
	parts := strings.Split(source, "'")
	for i := 0; i < len(parts); i += 2 {
		parts[i] = replacer.Replace(parts[i])
	}
	return strings.Join(parts, "'")
}
