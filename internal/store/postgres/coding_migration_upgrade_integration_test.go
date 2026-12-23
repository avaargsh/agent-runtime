package postgres_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/store/postgres"
)

func TestCodingMigrationV16PreservesRunAndOutbox(t *testing.T) {
	pool := newTestPool(t)
	store := postgres.New(pool)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Build the last pre-Coding schema from the committed SQL, not by
	// dropping tables from an already upgraded database.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	if _, err := tx.Exec(ctx, `CREATE TABLE runtime_schema_migrations (
		version BIGINT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
	)`); err != nil {
		t.Fatal(err)
	}
	for version := 1; version <= 16; version++ {
		files, err := filepath.Glob(fmt.Sprintf("migrations/%04d_*.up.sql", version))
		if err != nil || len(files) != 1 {
			t.Fatalf("v%d migration: paths %v, error %v", version, files, err)
		}
		ddl, err := os.ReadFile(files[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, string(ddl)); err != nil {
			t.Fatalf("apply v%d fixture: %v", version, err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO runtime_schema_migrations(version) VALUES ($1)", version); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, created, err := store.CreateOrGet(ctx, candidate("00000000-0000-4000-8000-000000000099")); err != nil || !created {
		t.Fatalf("create legacy Run and Outbox: created=%t, err=%v", created, err)
	}

	snapshot := func() (result [3]string) {
		t.Helper()
		for i, sql := range []string{
			"SELECT to_jsonb(r)::text FROM runs r",
			"SELECT to_jsonb(o)::text FROM runtime_outbox o",
			"SELECT jsonb_agg(to_jsonb(m) ORDER BY version)::text FROM runtime_schema_migrations m WHERE version <= 16",
		} {
			if err := pool.QueryRow(ctx, sql).Scan(&result[i]); err != nil {
				t.Fatalf("snapshot legacy state %d: %v", i, err)
			}
		}
		return result
	}
	ledger := func(want int) string {
		t.Helper()
		var count, max int
		var digest string
		err := pool.QueryRow(ctx, `SELECT count(*), max(version),
			jsonb_agg(to_jsonb(m) ORDER BY version)::text FROM runtime_schema_migrations m`).Scan(&count, &max, &digest)
		if err != nil || count != want || max != want {
			t.Fatalf("migration ledger: count=%d, max=%d, want %d, err=%v", count, max, want, err)
		}
		return digest
	}
	before := snapshot()
	ledger(16)
	var upgraded string
	for i := 0; i < 2; i++ {
		if err := store.Migrate(ctx); err != nil {
			t.Fatalf("Migrate pass %d: %v", i+1, err)
		}
		if snapshot() != before {
			t.Fatalf("Migrate pass %d changed legacy Run, Outbox or v1-v16 ledger", i+1)
		}
		var count int
		if err := pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM runs) + (SELECT count(*) FROM runtime_outbox)").Scan(&count); err != nil || count != 2 {
			t.Fatalf("Migrate pass %d changed legacy row count: %d, %v", i+1, count, err)
		}
		// Workspace and known read add v24-v25; retain every Coding/Finance migration and legacy row check.
		got := ledger(25)
		if i == 0 {
			upgraded = got
		} else if got != upgraded {
			t.Fatal("reapplying migrations changed the v25 ledger")
		}
	}
}
