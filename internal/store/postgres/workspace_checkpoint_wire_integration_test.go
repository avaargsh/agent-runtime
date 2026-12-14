package postgres_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/contextdata"
	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/securitycontext"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This test-only table exercises the exact wire representation in the existing
// isolated PostgreSQL schema. It is not a production migration or store API.
func TestWorkspaceCheckpointPostgresWireRoundTrip(t *testing.T) {
	pool, store := newTestStore(t)
	ctx := context.Background()
	command := testIntent()
	command.Input = []byte(`{"objective":"sre_incident_triage","service":"payments","signal":"latency"}`)
	principal := trustedSnapshot()
	receipt, err := store.AcceptIntentWithPrincipal(ctx, command, principal)
	if err != nil {
		t.Fatal(err)
	}
	ref := run.AcceptedDecisionRef{TenantID: receipt.TenantID, RunID: receipt.RunID, WorkflowID: receipt.WorkflowID,
		RunIntentID: receipt.RunIntentID, RequestDigest: receipt.RequestDigest}
	prepared, err := store.PrepareAcceptedDecision(ctx, ref, "11111111-2222-4333-8444-555555555555")
	if err != nil {
		t.Fatal(err)
	}
	security, err := securitycontext.New(securitycontext.Claims{
		TenantID: receipt.TenantID, SubjectID: principal.SubjectID, ActorID: principal.ActorID,
		AgentID: command.AgentID, AgentReleaseID: command.AgentReleaseID, SessionID: command.SessionID,
		RunID: receipt.RunID, RunAttemptID: prepared.AttemptID, TurnID: prepared.TurnID, PolicyRevision: principal.PolicyRevision,
	})
	if err != nil {
		t.Fatal(err)
	}
	scope := contextdata.WorkspaceCheckpointScope{Security: security, RunIntentID: receipt.RunIntentID}
	raw := []byte("untrusted workspace data")
	expected := contextdata.ExpectedWorkspaceArtifact{
		TenantID: receipt.TenantID, WorkspaceID: "workspace-test", RunIntentID: receipt.RunIntentID,
		ManifestRevision: 1, ManifestDigest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("fixture manifest"))),
		Path: "reports/data.txt", AssetDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(raw)), SizeBytes: int64(len(raw)),
	}
	asset := fmt.Sprintf(`{"path":%q,"digest":%q,"size_bytes":%d}`, expected.Path, expected.AssetDigest, expected.SizeBytes)
	reference := []byte(fmt.Sprintf(`{"source":"workspace.artifact","trust_level":"untrusted","instruction_authority":"none","tenant_id":%q,"workspace_id":%q,"run_intent_id":%q,"manifest_revision":1,"manifest_digest":%q,"asset":%s}`, expected.TenantID, expected.WorkspaceID, expected.RunIntentID, expected.ManifestDigest, asset))
	inline := []byte(fmt.Sprintf(`{"source":"workspace.file","trust_level":"untrusted","instruction_authority":"none","tenant_id":%q,"workspace_id":%q,"manifest_revision":1,"manifest_digest":%q,"asset":%s,"content":%q}`, expected.TenantID, expected.WorkspaceID, expected.ManifestDigest, asset, base64.StdEncoding.EncodeToString(raw)))
	record, err := contextdata.BuildWorkspaceCheckpoint(scope, expected, reference, inline)
	if err != nil {
		t.Fatal(err)
	}
	if err := contextdata.ValidateWorkspaceCheckpointRecord(record); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `CREATE TABLE runtime_workspace_checkpoints (
		turn_id uuid PRIMARY KEY REFERENCES runtime_decision_turns(turn_id),
		checkpoint bytea NOT NULL CHECK (octet_length(checkpoint) BETWEEN 1 AND 1024)
	)`); err != nil {
		t.Fatal(err)
	}
	// Reuse the existing immutable execution identity trigger in this test
	// schema only. No production checkpoint table or migration is installed.
	for _, sql := range []string{
		"CREATE TRIGGER test_checkpoint_no_mutation BEFORE UPDATE OR DELETE ON runtime_workspace_checkpoints FOR EACH ROW EXECUTE FUNCTION reject_runtime_execution_identity_mutation()",
		"CREATE TRIGGER test_checkpoint_no_truncate BEFORE TRUNCATE ON runtime_workspace_checkpoints FOR EACH STATEMENT EXECUTE FUNCTION reject_runtime_execution_identity_mutation()",
		"ALTER TABLE runtime_workspace_checkpoints ENABLE ALWAYS TRIGGER test_checkpoint_no_mutation",
		"ALTER TABLE runtime_workspace_checkpoints ENABLE ALWAYS TRIGGER test_checkpoint_no_truncate",
	} {
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	// Commit through a separate pool and then close it to ensure the read is
	// not a same-connection or in-memory replay.
	writer, err := pgxpool.NewWithConfig(ctx, pool.Config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writer.Close)
	tag, err := writer.Exec(ctx, `INSERT INTO runtime_workspace_checkpoints (turn_id,checkpoint) VALUES ($1::uuid,$2)`, prepared.TurnID, record)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("persist fixture: %v", err)
	}
	writer.Close()
	reader, err := pgxpool.NewWithConfig(ctx, pool.Config())
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var saved []byte
	var normalized string
	if err := reader.QueryRow(ctx, `SELECT checkpoint, convert_from(checkpoint,'UTF8')::jsonb::text FROM runtime_workspace_checkpoints WHERE turn_id=$1::uuid`, prepared.TurnID).Scan(&saved, &normalized); err != nil {
		t.Fatal(err)
	}
	t.Run("bytea_exact_reopen", func(t *testing.T) {
		if !bytes.Equal(record, saved) || contextdata.ValidateWorkspaceCheckpointRecord(saved) != nil {
			t.Fatal("persisted canonical bytes changed")
		}
		got, err := contextdata.RecoverWorkspaceCheckpoint(scope, expected, saved, reference, inline)
		if err != nil || !bytes.Equal(got.Content(), raw) {
			t.Fatalf("persisted checkpoint recovery: %v", err)
		}
	})
	t.Run("jsonb_text_not_canonical", func(t *testing.T) {
		if bytes.Equal(saved, []byte(normalized)) || contextdata.ValidateWorkspaceCheckpointRecord([]byte(normalized)) != contextdata.ErrInvalidWorkspaceContext {
			t.Fatal("JSONB textual projection unexpectedly treated as exact wire")
		}
	})
	t.Run("stale_observation_denied", func(t *testing.T) {
		stale := expected
		stale.ManifestRevision++
		got, err := contextdata.RecoverWorkspaceCheckpoint(scope, stale, saved, reference, inline)
		if err != contextdata.ErrInvalidWorkspaceContext || got.Content() != nil {
			t.Fatal("stale observation restored data")
		}
	})
	// Prototype one immutable record per fixture Turn. Explicit READ COMMITTED
	// and a separate SELECT avoid reusing the INSERT statement's snapshot.
	// This is not an authority fence or a production repository implementation.
	persist := func(ctx context.Context, tx pgx.Tx, turnID string, candidate []byte) error {
		if err := contextdata.ValidateWorkspaceCheckpointRecord(candidate); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO runtime_workspace_checkpoints (turn_id,checkpoint) VALUES ($1::uuid,$2) ON CONFLICT (turn_id) DO NOTHING`, turnID, candidate); err != nil {
			return err
		}
		var persisted []byte
		if err := tx.QueryRow(ctx, `SELECT checkpoint FROM runtime_workspace_checkpoints WHERE turn_id=$1::uuid`, turnID).Scan(&persisted); err != nil {
			return err
		}
		if !bytes.Equal(candidate, persisted) {
			return contextdata.ErrInvalidWorkspaceContext
		}
		return nil
	}
	write := func(ctx context.Context, turnID string, candidate []byte) error {
		tx, err := reader.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			return err
		}
		defer tx.Rollback(context.WithoutCancel(ctx))
		if err := persist(ctx, tx, turnID, candidate); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	replay := func(candidate []byte) error { return write(ctx, prepared.TurnID, candidate) }
	newExpected := expected
	newExpected.ManifestRevision++
	newReference := bytes.Replace(reference, []byte(`"manifest_revision":1`), []byte(`"manifest_revision":2`), 1)
	newInline := bytes.Replace(inline, []byte(`"manifest_revision":1`), []byte(`"manifest_revision":2`), 1)
	conflict, err := contextdata.BuildWorkspaceCheckpoint(scope, newExpected, newReference, newInline)
	if err != nil || bytes.Equal(conflict, record) {
		t.Fatalf("fixture requires a distinct valid record: %v", err)
	}
	t.Run("identical_replay", func(t *testing.T) {
		if err := replay(record); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("conflicting_replay", func(t *testing.T) {
		if err := replay(conflict); err != contextdata.ErrInvalidWorkspaceContext {
			t.Fatalf("different valid record was not rejected: %v", err)
		}
	})
	t.Run("concurrent_replay", func(t *testing.T) {
		const workers = 8
		results := make(chan error, workers)
		start := make(chan struct{})
		for i := 0; i < workers; i++ {
			go func(i int) {
				<-start
				candidate, want := record, error(nil)
				if i%2 != 0 {
					candidate, want = conflict, contextdata.ErrInvalidWorkspaceContext
				}
				if err := replay(candidate); err != want {
					results <- fmt.Errorf("worker %d: got %v, want %v", i, err, want)
					return
				}
				results <- nil
			}(i)
		}
		close(start)
		for i := 0; i < workers; i++ {
			if err := <-results; err != nil {
				t.Error(err)
			}
		}
	})
	for _, mutation := range []struct{ name, sql string }{
		{"update_denied", "UPDATE runtime_workspace_checkpoints SET checkpoint=checkpoint"},
		{"delete_denied", "DELETE FROM runtime_workspace_checkpoints"},
		{"truncate_denied", "TRUNCATE runtime_workspace_checkpoints"},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			_, err := reader.Exec(ctx, mutation.sql)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "P0001" || pgErr.Message != "immutable Runtime Attempt/Turn execution identity" {
				t.Fatalf("expected immutable trigger rejection: %v", err)
			}
		})
	}
	t.Run("one_unchanged_record", func(t *testing.T) {
		var count int
		var persisted []byte
		if err := reader.QueryRow(ctx, "SELECT count(*) FROM runtime_workspace_checkpoints").Scan(&count); err != nil || count != 1 {
			t.Fatalf("unexpected checkpoint count %d: %v", count, err)
		}
		if err := reader.QueryRow(ctx, "SELECT checkpoint FROM runtime_workspace_checkpoints WHERE turn_id=$1::uuid", prepared.TurnID).Scan(&persisted); err != nil || !bytes.Equal(persisted, record) {
			t.Fatalf("committed checkpoint changed: %v", err)
		}
	})
	// Allocate new real Turns using the existing identity owner; each record
	// is independently bound to its own Turn rather than reusing Turn 1.
	newTurn := func(t *testing.T, index int32) (string, []byte, []byte) {
		t.Helper()
		id, err := store.GetOrCreateTemporalTurn(ctx, receipt.TenantID, receipt.RunID, receipt.WorkflowID, prepared.ExecutionID, index)
		if err != nil || id.RunAttemptID != prepared.AttemptID || id.TurnID == prepared.TurnID {
			t.Fatalf("new fixture Turn: %v", err)
		}
		claims := scope.Security.Claims()
		claims.TurnID = id.TurnID
		sec, err := securitycontext.New(claims)
		if err != nil {
			t.Fatal(err)
		}
		bound := contextdata.WorkspaceCheckpointScope{Security: sec, RunIntentID: receipt.RunIntentID}
		first, err := contextdata.BuildWorkspaceCheckpoint(bound, expected, reference, inline)
		if err != nil {
			t.Fatal(err)
		}
		second, err := contextdata.BuildWorkspaceCheckpoint(bound, newExpected, newReference, newInline)
		if err != nil || bytes.Equal(first, second) {
			t.Fatalf("distinct Turn-bound records required: %v", err)
		}
		return id.TurnID, first, second
	}
	assertRecord := func(t *testing.T, turnID string, want []byte) {
		t.Helper()
		var persisted []byte
		if err := pool.QueryRow(ctx, "SELECT checkpoint FROM runtime_workspace_checkpoints WHERE turn_id=$1::uuid", turnID).Scan(&persisted); err != nil || !bytes.Equal(want, persisted) {
			t.Fatalf("unexpected committed record: %v", err)
		}
	}
	for _, tc := range []struct {
		name     string
		index    int32
		conflict bool
	}{
		{"first_write_same", 2, false},
		{"first_write_conflict", 3, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			turnID, winner, other := newTurn(t, tc.index)
			deadline, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			first, err := reader.BeginTx(deadline, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			defer first.Rollback(ctx)
			if err := persist(deadline, first, turnID, winner); err != nil {
				t.Fatal(err)
			}
			second, err := reader.BeginTx(deadline, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			firstPID, secondPID := int32(first.Conn().PgConn().PID()), int32(second.Conn().PgConn().PID())
			candidate, want := winner, error(nil)
			if tc.conflict {
				candidate, want = other, contextdata.ErrInvalidWorkspaceContext
			}
			result := make(chan error, 1)
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				defer second.Rollback(ctx)
				err := persist(deadline, second, turnID, candidate)
				if err == nil {
					err = second.Commit(deadline)
				}
				result <- err
			}()
			defer func() {
				cancel()
				_ = first.Rollback(ctx)
				<-finished
			}()
			// Prove the second writer actually waits for the uncommitted first
			// insert; a goroutine start signal alone is not lock evidence.
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			for {
				var blocked bool
				if err := pool.QueryRow(deadline, "SELECT $1::integer = ANY(pg_blocking_pids($2::integer))", firstPID, secondPID).Scan(&blocked); err != nil {
					t.Fatal(err)
				}
				if blocked {
					break
				}
				select {
				case err := <-result:
					t.Fatalf("second writer returned before lock wait: %v", err)
				case <-deadline.Done():
					t.Fatal("second writer never blocked on first insert")
				case <-ticker.C:
				}
			}
			if err := first.Commit(deadline); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-result:
				if err != want {
					t.Fatalf("second writer result %v, want %v", err, want)
				}
			case <-deadline.Done():
				t.Fatal("second writer did not finish after commit")
			}
			assertRecord(t, turnID, winner)
		})
	}
	t.Run("commit_failure_retry", func(t *testing.T) {
		turnID, first, second := newTurn(t, 4)
		// Inject a real deferred constraint failure at COMMIT in a test-only
		// table, not a mocked driver error or a failure before INSERT.
		if _, err := pool.Exec(ctx, `CREATE TABLE test_checkpoint_commit_fault (
			turn_id uuid NOT NULL REFERENCES runtime_decision_turns(turn_id) DEFERRABLE INITIALLY DEFERRED
		)`); err != nil {
			t.Fatal(err)
		}
		tx, err := reader.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if err := persist(ctx, tx, turnID, first); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO test_checkpoint_commit_fault VALUES ('00000000-0000-4000-8000-000000000000')"); err != nil {
			t.Fatalf("fault must remain deferred until COMMIT: %v", err)
		}
		var pgErr *pgconn.PgError
		if err := tx.Commit(ctx); !errors.As(err, &pgErr) || pgErr.Code != "23503" {
			t.Fatalf("expected deferred foreign-key commit failure: %v", err)
		}
		var count int
		if err := pool.QueryRow(ctx, "SELECT count(*) FROM runtime_workspace_checkpoints WHERE turn_id=$1::uuid", turnID).Scan(&count); err != nil || count != 0 {
			t.Fatalf("failed transaction retained checkpoint: %d %v", count, err)
		}
		if err := write(ctx, turnID, second); err != nil {
			t.Fatalf("retry after rollback: %v", err)
		}
		assertRecord(t, turnID, second)
		if err := write(ctx, turnID, first); err != contextdata.ErrInvalidWorkspaceContext {
			t.Fatalf("rolled back record replaced committed retry: %v", err)
		}
	})
	// Exercise the actual internal scope lock in the same transaction as
	// the test-only record write. No production table is introduced here.
	scoped := func(t *testing.T, index int32) (contextdata.WorkspaceCheckpointScope, []byte) {
		t.Helper()
		turnID, candidate, _ := newTurn(t, index)
		claims := scope.Security.Claims()
		claims.TurnID = turnID
		sec, err := securitycontext.New(claims)
		if err != nil {
			t.Fatal(err)
		}
		return contextdata.WorkspaceCheckpointScope{Security: sec, RunIntentID: receipt.RunIntentID}, candidate
	}
	fenced := func(ctx context.Context, tx pgx.Tx, bound contextdata.WorkspaceCheckpointScope, execution string, candidate []byte) error {
		if err := store.LockWorkspaceCheckpointScopeForTest(ctx, tx, bound, execution); err != nil {
			return err
		}
		return persist(ctx, tx, bound.Security.TurnID(), candidate)
	}
	fencedWrite := func(bound contextdata.WorkspaceCheckpointScope, execution string, candidate []byte, isolation pgx.TxIsoLevel) error {
		tx, err := reader.BeginTx(ctx, pgx.TxOptions{IsoLevel: isolation})
		if err != nil {
			return err
		}
		defer tx.Rollback(ctx)
		if err := fenced(ctx, tx, bound, execution, candidate); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	current, currentRecord := scoped(t, 5)
	t.Run("repository_commit_failure_retry", func(t *testing.T) {
		// Inject a real deferred failure into the actual Store-owned
		// transaction, rather than only the test-local persist helper.
		if _, err := pool.Exec(ctx, `CREATE FUNCTION test_workspace_checkpoint_commit_failure()
			RETURNS trigger LANGUAGE plpgsql AS $checkpoint_fault$
			BEGIN
				RAISE EXCEPTION 'test checkpoint commit fault' USING ERRCODE = '23514';
			END;
			$checkpoint_fault$`); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := pool.Exec(ctx, "DROP FUNCTION test_workspace_checkpoint_commit_failure()"); err != nil {
				t.Error(err)
			}
		}()
		if _, err := pool.Exec(ctx, `CREATE CONSTRAINT TRIGGER test_workspace_checkpoint_commit_fault
			AFTER INSERT ON runtime_workspace_checkpoints
			DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
			EXECUTE FUNCTION test_workspace_checkpoint_commit_failure()`); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := pool.Exec(ctx, "DROP TRIGGER IF EXISTS test_workspace_checkpoint_commit_fault ON runtime_workspace_checkpoints"); err != nil {
				t.Error(err)
			}
		}()
		// Independently demonstrate that the fault fires at COMMIT,
		// not at the INSERT statement.
		tx, err := reader.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err := tx.Exec(ctx, "INSERT INTO runtime_workspace_checkpoints (turn_id, checkpoint) VALUES ($1::uuid, $2)", current.Security.TurnID(), currentRecord); err != nil {
			t.Fatalf("fault fired before commit: %v", err)
		}
		var pgErr *pgconn.PgError
		if err := tx.Commit(ctx); !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Fatalf("expected deferred check violation: %v", err)
		}
		if err := store.SaveWorkspaceCheckpoint(ctx, current, prepared.ExecutionID, newExpected, newReference, newInline); !errors.Is(err, run.ErrRepositoryUnavailable) {
			t.Fatalf("Store incorrectly accepted failed commit: %v", err)
		}
		var count int
		if err := pool.QueryRow(ctx, "SELECT count(*) FROM runtime_workspace_checkpoints WHERE turn_id=$1::uuid", current.Security.TurnID()).Scan(&count); err != nil || count != 0 {
			t.Fatalf("failed Store commit retained checkpoint: %d %v", count, err)
		}
		got, err := postgres.New(reader).RecoverWorkspaceCheckpoint(ctx, current, prepared.ExecutionID, newExpected, newReference, newInline)
		if err != contextdata.ErrInvalidWorkspaceContext || got.Content() != nil || got.ReferenceDigest() != "" {
			t.Fatalf("failed Store commit exposed content: %v", err)
		}
		if _, err := pool.Exec(ctx, "DROP TRIGGER test_workspace_checkpoint_commit_fault ON runtime_workspace_checkpoints"); err != nil {
			t.Fatal(err)
		}
		// A different valid observation can win after a proven rollback.
		if err := store.SaveWorkspaceCheckpoint(ctx, current, prepared.ExecutionID, expected, reference, inline); err != nil {
			t.Fatalf("Store retry after rollback: %v", err)
		}
		assertRecord(t, current.Security.TurnID(), currentRecord)
		got, err = postgres.New(reader).RecoverWorkspaceCheckpoint(ctx, current, prepared.ExecutionID, expected, reference, inline)
		if err != nil || !bytes.Equal(got.Content(), raw) {
			t.Fatalf("committed retry did not recover: %v", err)
		}
		if err := store.SaveWorkspaceCheckpoint(ctx, current, prepared.ExecutionID, newExpected, newReference, newInline); err != contextdata.ErrInvalidWorkspaceContext {
			t.Fatalf("failed original observation replaced committed retry: %v", err)
		}
		assertRecord(t, current.Security.TurnID(), currentRecord)
	})
	t.Run("repository_save_recover", func(t *testing.T) {
		for i := 0; i < 2; i++ {
			if err := store.SaveWorkspaceCheckpoint(ctx, current, prepared.ExecutionID, expected, reference, inline); err != nil {
				t.Fatal(err)
			}
		}
		// Independent pool and Store instance, no process-local checkpoint cache.
		reopened := postgres.New(reader)
		got, err := reopened.RecoverWorkspaceCheckpoint(ctx, current, prepared.ExecutionID, expected, reference, inline)
		if err != nil || !bytes.Equal(got.Content(), raw) || got.ReferenceDigest() != fmt.Sprintf("sha256:%x", sha256.Sum256(reference)) {
			t.Fatalf("repository recovery: %v", err)
		}
		assertRecord(t, current.Security.TurnID(), currentRecord)
	})
	t.Run("repository_conflicting_observation", func(t *testing.T) {
		if err := store.SaveWorkspaceCheckpoint(ctx, current, prepared.ExecutionID, newExpected, newReference, newInline); err != contextdata.ErrInvalidWorkspaceContext {
			t.Fatalf("conflicting observation not rejected: %v", err)
		}
		got, err := store.RecoverWorkspaceCheckpoint(ctx, current, prepared.ExecutionID, newExpected, newReference, newInline)
		if err != contextdata.ErrInvalidWorkspaceContext || got.Content() != nil || got.ReferenceDigest() != "" {
			t.Fatalf("conflicting observation recovered: %v", err)
		}
		assertRecord(t, current.Security.TurnID(), currentRecord)
	})
	t.Run("scope_current", func(t *testing.T) {
		if err := fencedWrite(current, prepared.ExecutionID, currentRecord, pgx.ReadCommitted); err != nil {
			t.Fatal(err)
		}
		assertRecord(t, current.Security.TurnID(), currentRecord)
	})
	next, nextRecord := scoped(t, 6)
	t.Run("repository_missing_or_invalid", func(t *testing.T) {
		got, err := store.RecoverWorkspaceCheckpoint(ctx, next, prepared.ExecutionID, expected, reference, inline)
		if err != contextdata.ErrInvalidWorkspaceContext || got.Content() != nil || got.ReferenceDigest() != "" {
			t.Fatalf("missing record recovered: %v", err)
		}
		if err := store.SaveWorkspaceCheckpoint(ctx, next, prepared.ExecutionID, expected, reference, []byte("invalid")); err != contextdata.ErrInvalidWorkspaceContext {
			t.Fatalf("invalid content not rejected: %v", err)
		}
		var count int
		if err := pool.QueryRow(ctx, "SELECT count(*) FROM runtime_workspace_checkpoints WHERE turn_id=$1::uuid", next.Security.TurnID()).Scan(&count); err != nil || count != 0 {
			t.Fatalf("invalid or missing operation created a row: %d %v", count, err)
		}
	})
	t.Run("repository_stale_turn", func(t *testing.T) {
		if err := store.SaveWorkspaceCheckpoint(ctx, current, prepared.ExecutionID, expected, reference, inline); err != contextdata.ErrInvalidWorkspaceContext {
			t.Fatalf("stale Turn replay accepted: %v", err)
		}
		got, err := store.RecoverWorkspaceCheckpoint(ctx, current, prepared.ExecutionID, expected, reference, inline)
		if err != contextdata.ErrInvalidWorkspaceContext || got.Content() != nil || got.ReferenceDigest() != "" {
			t.Fatalf("stale Turn recovered: %v", err)
		}
	})
	t.Run("scope_stale_turn", func(t *testing.T) {
		if err := fencedWrite(current, prepared.ExecutionID, currentRecord, pgx.ReadCommitted); err != contextdata.ErrInvalidWorkspaceContext {
			t.Fatalf("stale Turn was not denied: %v", err)
		}
	})
	t.Run("scope_mismatch", func(t *testing.T) {
		for name, mutate := range map[string]func(*securitycontext.Claims){
			"tenant":  func(c *securitycontext.Claims) { c.TenantID = "other-tenant" },
			"subject": func(c *securitycontext.Claims) { c.SubjectID = "other-subject" },
			"actor":   func(c *securitycontext.Claims) { c.ActorID = "other-actor" },
			"agent":   func(c *securitycontext.Claims) { c.AgentID = "other-agent" },
			"release": func(c *securitycontext.Claims) { c.AgentReleaseID = "other-release" },
			"session": func(c *securitycontext.Claims) { c.SessionID = "other-session" },
			"attempt": func(c *securitycontext.Claims) { c.RunAttemptID = "00000000-0000-4000-8000-000000000001" },
			"policy":  func(c *securitycontext.Claims) { c.PolicyRevision = "other-policy" },
		} {
			t.Run(name, func(t *testing.T) {
				claims := next.Security.Claims()
				mutate(&claims)
				sec, err := securitycontext.New(claims)
				if err != nil {
					t.Fatal(err)
				}
				wrong := contextdata.WorkspaceCheckpointScope{Security: sec, RunIntentID: next.RunIntentID}
				if err := fencedWrite(wrong, prepared.ExecutionID, nextRecord, pgx.ReadCommitted); err != contextdata.ErrInvalidWorkspaceContext {
					t.Fatalf("scope mismatch not denied: %v", err)
				}
			})
		}
		wrong := next
		wrong.RunIntentID = "00000000-0000-4000-8000-000000000002"
		if err := fencedWrite(wrong, prepared.ExecutionID, nextRecord, pgx.ReadCommitted); err != contextdata.ErrInvalidWorkspaceContext {
			t.Fatalf("wrong RunIntent not denied: %v", err)
		}
		if err := fencedWrite(next, "00000000-0000-4000-8000-000000000003", nextRecord, pgx.ReadCommitted); err != contextdata.ErrInvalidWorkspaceContext {
			t.Fatalf("wrong Temporal execution not denied: %v", err)
		}
	})
	t.Run("scope_wrong_isolation", func(t *testing.T) {
		for _, isolation := range []pgx.TxIsoLevel{pgx.RepeatableRead, pgx.Serializable} {
			if err := fencedWrite(next, prepared.ExecutionID, nextRecord, isolation); err != contextdata.ErrInvalidWorkspaceContext {
				t.Fatalf("unsupported isolation %s not denied: %v", isolation, err)
			}
		}
	})
	t.Run("scope_cancellation_wait", func(t *testing.T) {
		deadline, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		cancellation, err := pool.BeginTx(deadline, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			t.Fatal(err)
		}
		defer cancellation.Rollback(ctx)
		tag, err := cancellation.Exec(deadline, "UPDATE runs SET status='CANCELLED', updated_at=clock_timestamp() WHERE tenant_id=$1 AND run_id=$2::uuid AND status='RUNNING'", receipt.TenantID, receipt.RunID)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("fixture cancellation: %v", err)
		}
		worker, err := reader.BeginTx(deadline, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			t.Fatal(err)
		}
		cancelPID, workerPID := int32(cancellation.Conn().PgConn().PID()), int32(worker.Conn().PgConn().PID())
		result := make(chan error, 1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer worker.Rollback(ctx)
			err := fenced(deadline, worker, next, prepared.ExecutionID, nextRecord)
			if err == nil {
				err = worker.Commit(deadline)
			}
			result <- err
		}()
		defer func() {
			cancel()
			_ = cancellation.Rollback(ctx)
			<-done
		}()
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			var blocked bool
			if err := pool.QueryRow(deadline, "SELECT $1::integer = ANY(pg_blocking_pids($2::integer))", cancelPID, workerPID).Scan(&blocked); err != nil {
				t.Fatal(err)
			}
			if blocked {
				break
			}
			select {
			case err := <-result:
				t.Fatalf("scope check returned before cancellation lock wait: %v", err)
			case <-deadline.Done():
				t.Fatal("scope check never waited for Run lock")
			case <-ticker.C:
			}
		}
		if err := cancellation.Commit(deadline); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-result:
			if err != contextdata.ErrInvalidWorkspaceContext {
				t.Fatalf("committed cancellation not denied: %v", err)
			}
		case <-deadline.Done():
			t.Fatal("scope check did not finish")
		}
		var count int
		if err := pool.QueryRow(ctx, "SELECT count(*) FROM runtime_workspace_checkpoints WHERE turn_id=$1::uuid", next.Security.TurnID()).Scan(&count); err != nil || count != 0 {
			t.Fatalf("denied checkpoint persisted: %d %v", count, err)
		}
		assertRecord(t, current.Security.TurnID(), currentRecord)
	})
	t.Run("repository_cancelled", func(t *testing.T) {
		if err := store.SaveWorkspaceCheckpoint(ctx, next, prepared.ExecutionID, expected, reference, inline); err != contextdata.ErrInvalidWorkspaceContext {
			t.Fatalf("cancelled Run saved checkpoint: %v", err)
		}
		got, err := store.RecoverWorkspaceCheckpoint(ctx, next, prepared.ExecutionID, expected, reference, inline)
		if err != contextdata.ErrInvalidWorkspaceContext || got.Content() != nil || got.ReferenceDigest() != "" {
			t.Fatalf("cancelled Run recovered content: %v", err)
		}
		var count int
		if err := pool.QueryRow(ctx, "SELECT count(*) FROM runtime_workspace_checkpoints WHERE turn_id=$1::uuid", next.Security.TurnID()).Scan(&count); err != nil || count != 0 {
			t.Fatalf("cancelled repository operation created a row: %d %v", count, err)
		}
	})
}
