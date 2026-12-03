package postgres_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
)

func metadataCheckpointInput() []byte {
	return []byte(`{"objective":"datahub_lineage_capture","scope":{"resource_ref":"datahub-source.` + strings.Repeat("a", 64) + `","arguments":{"dataset_urn":"urn:li:dataset:(finance.销售)","snapshot_digest":"sha256:` + strings.Repeat("b", 64) + `","candidate_digest":"sha256:` + strings.Repeat("c", 64) + `","enrollment_digest":"sha256:` + strings.Repeat("d", 64) + `"}}}`)
}

func TestMetadataCheckpointReusesImmutableRunAndTurn(t *testing.T) {
	pool, store := newTestStore(t)
	ctx := context.Background()
	command := testIntent()
	command.Input = metadataCheckpointInput()
	principal := trustedSnapshot()
	// Match the SRE authority's actor/subject requirement so the denial
	// below exercises protocol isolation, not an unrelated identity gate.
	principal.ActorID = principal.SubjectID
	receipt, err := store.AcceptIntentWithPrincipal(ctx, command, principal)
	if err != nil {
		t.Fatal(err)
	}
	ref := run.AcceptedDecisionRef{TenantID: receipt.TenantID, RunID: receipt.RunID, WorkflowID: receipt.WorkflowID, RunIntentID: receipt.RunIntentID, RequestDigest: receipt.RequestDigest}
	const execution = "11111111-2222-4333-8444-555555555555"
	if _, err := store.PrepareAcceptedDecision(ctx, ref, execution); !errors.Is(err, run.ErrDecisionPreparationDenied) {
		t.Fatalf("SRE path accepted metadata input: %v", err)
	}
	want, err := run.DigestMetadataDecisionInput(command.Input)
	if err != nil {
		t.Fatal(err)
	}
	first, err := store.PrepareAcceptedMetadataDecision(ctx, ref, execution)
	if err != nil || first.AcceptedDecisionRef != ref || first.ExecutionID != execution || first.InputDigest != want || first.Phase != run.DecisionWaitingAuthority || first.AttemptID == "" || first.TurnID == "" || first.PolicyRevision != principal.PolicyRevision || first.ConfigDigest != principal.ConfigDigest {
		t.Fatalf("metadata checkpoint: %+v %v", first, err)
	}
	replay, err := postgres.New(pool).PrepareAcceptedMetadataDecision(ctx, ref, execution)
	if err != nil || replay != first {
		t.Fatalf("metadata replay changed checkpoint: %+v %v", replay, err)
	}
	foreign := ref
	foreign.TenantID = "other-tenant"
	if _, err := store.PrepareAcceptedMetadataDecision(ctx, foreign, execution); err == nil {
		t.Fatal("foreign tenant obtained checkpoint")
	}
	wrong := ref
	wrong.RequestDigest = "sha256:" + strings.Repeat("f", 64)
	if _, err := store.PrepareAcceptedMetadataDecision(ctx, wrong, execution); err == nil {
		t.Fatal("wrong request digest obtained checkpoint")
	}
	if _, err := store.PrepareAcceptedMetadataDecision(ctx, ref, secondTemporalExecutionID); err == nil {
		t.Fatal("second execution obtained checkpoint")
	}
	if got, err := store.GetDecisionAuthority(ctx, ref.TenantID, ref.RunID, first.TurnID); err == nil || got != (run.DecisionAuthority{}) {
		t.Fatalf("SRE authority exposed a metadata checkpoint: %+v %v", got, err)
	}
	var checkpoints, attempts, turns int
	if err := pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM runtime_decision_checkpoints), (SELECT count(*) FROM runtime_run_attempts), (SELECT count(*) FROM runtime_decision_turns)").Scan(&checkpoints, &attempts, &turns); err != nil || checkpoints != 1 || attempts != 1 || turns != 1 {
		t.Fatalf("duplicate state: %d/%d/%d %v", checkpoints, attempts, turns, err)
	}
	if _, err := pool.Exec(ctx, "UPDATE runtime_decision_checkpoints SET input_digest='sha256:'||repeat('f',64)"); err == nil {
		t.Fatal("metadata checkpoint digest mutated")
	}
	if err := store.CancelPreparedDecision(ctx, ref, execution); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PrepareAcceptedMetadataDecision(ctx, ref, execution); !errors.Is(err, run.ErrDecisionPreparationDenied) {
		t.Fatalf("cancelled metadata Run resumed: %v", err)
	}
}

func TestMetadataCheckpointDenialsAndRollback(t *testing.T) {
	for _, name := range []string{"SRE input", "open breaker", "insert rollback"} {
		t.Run(name, func(t *testing.T) {
			pool, store := newTestStore(t)
			ctx := context.Background()
			command := testIntent()
			command.Input = metadataCheckpointInput()
			if name == "SRE input" {
				command.Input = []byte(`{"objective":"sre_incident_triage","service":"payments","signal":"errors"}`)
			}
			receipt, err := store.AcceptIntentWithPrincipal(ctx, command, trustedSnapshot())
			if err != nil {
				t.Fatal(err)
			}
			ref := run.AcceptedDecisionRef{TenantID: receipt.TenantID, RunID: receipt.RunID, WorkflowID: receipt.WorkflowID, RunIntentID: receipt.RunIntentID, RequestDigest: receipt.RequestDigest}
			const execution = "11111111-2222-4333-8444-555555555555"
			switch name {
			case "open breaker":
				initial, err := store.GetRunBreaker(ctx, ref.TenantID, ref.RunID)
				if err != nil {
					t.Fatal(err)
				}
				opened, err := initial.Trip("UNAUTHORIZED_EGRESS", "metadata-checkpoint-test", initial.UpdatedAt.Add(time.Second))
				if err != nil {
					t.Fatal(err)
				}
				if err := store.CompareAndSwapBreaker(ctx, initial.Version, opened); err != nil {
					t.Fatal(err)
				}
			case "insert rollback":
				for _, sql := range []string{
					"CREATE FUNCTION reject_metadata_checkpoint_insert() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''forced checkpoint insert failure''; END;'",
					"CREATE TRIGGER reject_metadata_checkpoint_insert BEFORE INSERT ON runtime_decision_checkpoints FOR EACH ROW EXECUTE FUNCTION reject_metadata_checkpoint_insert()",
				} {
					if _, err := pool.Exec(ctx, sql); err != nil {
						t.Fatal(err)
					}
				}
			}
			if _, err := store.PrepareAcceptedMetadataDecision(ctx, ref, execution); err == nil {
				t.Fatal("invalid metadata preparation succeeded")
			}
			var checkpoints, attempts, turns int
			if err := pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM runtime_decision_checkpoints), (SELECT count(*) FROM runtime_run_attempts), (SELECT count(*) FROM runtime_decision_turns)").Scan(&checkpoints, &attempts, &turns); err != nil || checkpoints != 0 || attempts != 0 || turns != 0 {
				t.Fatalf("denied preparation left orphan state: %d/%d/%d %v", checkpoints, attempts, turns, err)
			}
			if name == "insert rollback" {
				if _, err := pool.Exec(ctx, "DROP TRIGGER reject_metadata_checkpoint_insert ON runtime_decision_checkpoints"); err != nil {
					t.Fatal(err)
				}
				if _, err := store.PrepareAcceptedMetadataDecision(ctx, ref, execution); err != nil {
					t.Fatalf("rollback not recoverable: %v", err)
				}
			}
		})
	}
}
