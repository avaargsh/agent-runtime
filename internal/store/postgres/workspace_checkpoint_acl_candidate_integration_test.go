package postgres_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Test only: exercise real LOGIN roles against the proposed relation.
// The writer grant covers this fact table, not the other Run locks needed
// by the Store API. Neither ACL establishes remote content authorization.
func TestWorkspaceCheckpointACLCandidate(t *testing.T) {
	pool, store, receipt := runningPrincipalRun(t)
	ctx := context.Background()
	turn, err := store.GetOrCreateTemporalTurn(ctx, receipt.TenantID, receipt.RunID, receipt.WorkflowID, guardAuthorityExecutionID, 1)
	if err != nil {
		t.Fatal(err)
	}
	ddl, err := os.ReadFile("testdata/workspace_checkpoint_schema_candidate.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, string(ddl)); err != nil {
		t.Fatal(err)
	}
	schema := pool.Config().ConnConfig.RuntimeParams["search_path"]
	table := pgx.Identifier{schema, "runtime_workspace_checkpoints"}.Sanitize()
	newRole := func(t *testing.T, grants string) *pgxpool.Pool {
		t.Helper()
		role := "ws_acl_" + strings.ReplaceAll(uuid.NewString(), "-", "")
		password := uuid.NewString()
		ident := pgx.Identifier{role}.Sanitize()
		if _, err := pool.Exec(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS", ident, password)); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := pool.Exec(context.Background(), "DROP OWNED BY "+ident); err != nil {
				t.Error(err)
			}
			if _, err := pool.Exec(context.Background(), "DROP ROLE "+ident); err != nil {
				t.Error(err)
			}
		})
		if _, err := pool.Exec(ctx, "GRANT USAGE ON SCHEMA "+pgx.Identifier{schema}.Sanitize()+" TO "+ident); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, "GRANT "+grants+" ON TABLE "+table+" TO "+ident); err != nil {
			t.Fatal(err)
		}
		cfg, err := pgxpool.ParseConfig(os.Getenv("TEST_DATABASE_URL"))
		if err != nil {
			t.Fatal(err)
		}
		cfg.ConnConfig.User = role
		cfg.ConnConfig.Password = password
		if cfg.ConnConfig.RuntimeParams == nil {
			cfg.ConnConfig.RuntimeParams = make(map[string]string)
		}
		cfg.ConnConfig.RuntimeParams["search_path"] = schema
		cfg.ConnConfig.RuntimeParams["default_transaction_read_only"] = "off"
		conn, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(conn.Close)
		var current, session string
		if err := conn.QueryRow(ctx, "SELECT current_user, session_user").Scan(&current, &session); err != nil || current != role || session != role {
			t.Fatalf("unexpected login identity: %q %q (%v)", current, session, err)
		}
		return conn
	}
	writer := newRole(t, "SELECT, INSERT")
	reader := newRole(t, "SELECT")
	// Synthetic bytes only, to test database ACLs independently of the
	// canonical wire validator and Store-owned authorization transaction.
	record := []byte("acl fixture")
	insert := "INSERT INTO " + table + " (turn_id,checkpoint) VALUES ($1::uuid,$2) ON CONFLICT (turn_id) DO NOTHING"
	t.Run("writer_insert_replay", func(t *testing.T) {
		for i, want := range []int64{1, 0} {
			tag, err := writer.Exec(ctx, insert, turn.TurnID, record)
			if err != nil || tag.RowsAffected() != want {
				t.Fatalf("insert %d: rows=%d err=%v", i, tag.RowsAffected(), err)
			}
		}
	})
	t.Run("reader_select", func(t *testing.T) {
		var got []byte
		if err := reader.QueryRow(ctx, "SELECT checkpoint FROM "+table+" WHERE turn_id=$1::uuid", turn.TurnID).Scan(&got); err != nil || !bytes.Equal(got, record) {
			t.Fatalf("reader failed exact read: %v", err)
		}
	})
	for _, tc := range []struct {
		name string
		conn *pgxpool.Pool
		sql  string
		args []any
	}{
		{"reader_insert_denied", reader, insert, []any{turn.TurnID, record}},
		{"writer_update_denied", writer, "UPDATE " + table + " SET checkpoint=checkpoint", nil},
		{"writer_delete_denied", writer, "DELETE FROM " + table, nil},
		{"writer_truncate_denied", writer, "TRUNCATE " + table, nil},
		{"writer_ddl_denied", writer, "ALTER TABLE " + table + " ADD COLUMN injected text", nil},
		{"reader_update_denied", reader, "UPDATE " + table + " SET checkpoint=checkpoint", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.conn.Exec(ctx, tc.sql, tc.args...)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
				t.Fatalf("expected ACL denial (42501), got %v", err)
			}
		})
	}
	t.Run("record_unchanged", func(t *testing.T) {
		var count int
		if err := reader.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&count); err != nil || count != 1 {
			t.Fatalf("checkpoint count=%d err=%v", count, err)
		}
		var got []byte
		if err := reader.QueryRow(ctx, "SELECT checkpoint FROM "+table+" WHERE turn_id=$1::uuid", turn.TurnID).Scan(&got); err != nil || !bytes.Equal(got, record) {
			t.Fatalf("checkpoint changed: %v", err)
		}
	})

	// Exercise the existing startup role attestor on the exact Workspace
	// relation with real role drift, independently of direct SQL ACL tests.
	readOnlyConfig := reader.Config()
	readOnlyConfig.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
	readOnly, err := pgxpool.NewWithConfig(ctx, readOnlyConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(readOnly.Close)
	readerIdent := pgx.Identifier{reader.Config().ConnConfig.User}.Sanitize()
	writerIdent := pgx.Identifier{writer.Config().ConnConfig.User}.Sanitize()
	verify := func(conn *pgxpool.Pool) bool {
		return postgres.VerifyWorkspaceCheckpointReadOnlyRoleForTest(ctx, conn)
	}
	t.Run("reader_startup_attested", func(t *testing.T) {
		if !verify(readOnly) {
			t.Fatal("legitimate SELECT-only Workspace role rejected")
		}
	})
	for _, tc := range []struct {
		name, grant, revoke string
	}{
		{"reader_column_update_drift", "GRANT UPDATE (checkpoint) ON " + table + " TO " + readerIdent, "REVOKE UPDATE (checkpoint) ON " + table + " FROM " + readerIdent},
		{"reader_membership_drift", "GRANT " + writerIdent + " TO " + readerIdent, "REVOKE " + writerIdent + " FROM " + readerIdent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := pool.Exec(ctx, tc.grant); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := pool.Exec(ctx, tc.revoke); err != nil {
					t.Error(err)
				}
			}()
			if verify(readOnly) {
				t.Fatal("Workspace role drift passed startup attestation")
			}
		})
	}
	t.Run("reader_search_path_drift", func(t *testing.T) {
		cfg := readOnly.Config()
		cfg.ConnConfig.RuntimeParams["search_path"] = schema + ",public"
		conn, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if verify(conn) {
			t.Fatal("ambiguous search_path passed startup attestation")
		}
	})
	t.Run("reader_startup_restored", func(t *testing.T) {
		if !verify(readOnly) {
			t.Fatal("restored SELECT-only Workspace role rejected")
		}
	})
}
