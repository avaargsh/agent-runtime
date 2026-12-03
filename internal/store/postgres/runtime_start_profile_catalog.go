package postgres

import (
	"context"
	"fmt"
	"strings"
)

// Protect rolling upgrade: an old dispatcher depends on the database
// trigger to keep finance rows out of the original event type.
func verifyRuntimeStartProfileCatalog(ctx context.Context, db harnessCatalogReader) error {
	source, err := migrationFiles.ReadFile("migrations/0017_runtime_start_profile.up.sql")
	if err != nil {
		return err
	}
	parts := strings.Split(string(source), "$runtime_start_profile$")
	if len(parts) != 3 {
		return fmt.Errorf("invalid Runtime start profile migration source")
	}
	var valid bool
	err = db.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM pg_catalog.pg_trigger tg
			JOIN pg_catalog.pg_class r ON r.oid=tg.tgrelid
			JOIN pg_catalog.pg_namespace ns ON ns.oid=r.relnamespace
			JOIN pg_catalog.pg_proc fn ON fn.oid=tg.tgfoid
			JOIN pg_catalog.pg_language lang ON lang.oid=fn.prolang
			WHERE ns.nspname=current_schema() AND r.relname='runtime_outbox' AND r.relkind='r'
			  AND tg.tgname='runtime_outbox_start_profile' AND tg.tgtype=23 AND tg.tgenabled='A'
			  AND NOT tg.tgisinternal AND tg.tgqual IS NULL AND tg.tgattr::text=''
			  AND tg.tgnargs=0 AND tg.tgconstraint=0
			  AND fn.pronamespace=r.relnamespace AND fn.proname='route_runtime_start_profile'
			  AND fn.prosrc=$1 AND NOT fn.prosecdef AND fn.pronargs=0 AND fn.prokind='f'
			  AND fn.prorettype='pg_catalog.trigger'::regtype AND lang.lanname='plpgsql'
			  AND fn.proconfig=ARRAY['search_path=pg_catalog']
		)
	`, parts[1]).Scan(&valid)
	if err != nil || !valid {
		return fmt.Errorf("Runtime start profile catalog drift: %v", err)
	}
	return nil
}
