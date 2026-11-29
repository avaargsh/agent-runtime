package postgres_test

import (
	"context"
	"errors"
	"testing"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/google/uuid"
)

const disposableCodingIssueFixture = `{"kind":"github.issue.fix.v1","issue_url":"https://github.com/avaargsh/tmp/issues/1","issue_snapshot_digest":"sha256:1dbe66a090f87fe6e19af59c00956346b6bfeed8907c31cfe58eb6196addfaad","target_branch":"main","experiment_baseline_sha":"c40b13960956eab74c5061e1cac8887194a70d3f","integration_baseline_sha":"c40b13960956eab74c5061e1cac8887194a70d3f","acceptance_rules_digest":"sha256:3333333333333333333333333333333333333333333333333333333333333333","budget":{"max_tokens":1000,"max_runtime_seconds":600,"max_sandbox_seconds":300}}`

func TestDisposableCodingCheckpoint(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		allowed     bool
	}{
		{"stores one immutable snapshot", disposableCodingIssueFixture, true},
		{"denies ordinary SRE input without writes", `{"objective":"sre_incident_triage","service":"payments","signal":"latency"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool, store := newTestStore(t)
			ctx := context.Background()
			cmd := testIntent()
			cmd.Input = []byte(tc.input)
			snap := trustedSnapshot()
			receipt, err := store.AcceptIntentWithPrincipal(ctx, cmd, snap)
			if err != nil {
				t.Fatal(err)
			}
			ref := run.AcceptedCodingRef{TenantID: receipt.TenantID, RunID: receipt.RunID, RunIntentID: receipt.RunIntentID,
				RequestDigest: receipt.RequestDigest, WorkflowID: receipt.WorkflowID}
			if !tc.allowed {
				if _, err := store.RecordPendingCodingCancelRequest(ctx, ref, uuid.NewString()); !errors.Is(err, postgres.ErrCodingCancelRequestDenied) {
					t.Fatalf("ordinary SRE input entered pre-bind Coding cancellation: %v", err)
				}
			}
			const execution = "00000000-0000-4000-8000-000000000031"
			first, err := store.PrepareDisposableCoding(ctx, ref, execution)
			expected := 0
			if tc.allowed {
				expected = 1
				_, digest, decodeErr := run.DecodeDisposableIssueInput(cmd.Input)
				if err != nil || decodeErr != nil || first.ExecutionID != execution || first.AttemptID == "" || first.TurnID == "" ||
					first.InputDigest != digest || first.PolicyRevision != snap.PolicyRevision || first.ConfigDigest != snap.ConfigDigest {
					t.Fatalf("invalid checkpoint: %+v %v", first, err)
				}
				replay, err := postgres.New(pool).PrepareDisposableCoding(ctx, ref, execution)
				if err != nil || replay != first {
					t.Fatalf("replay changed checkpoint: %+v %v", replay, err)
				}
				if _, err := pool.Exec(ctx, "UPDATE runtime_coding_checkpoints SET input_digest=input_digest"); err == nil {
					t.Fatal("checkpoint can be updated")
				}
			} else if !errors.Is(err, run.ErrDisposableIssueInput) || first != (run.CodingCheckpoint{}) {
				t.Fatalf("SRE entered Coding lane: %+v %v", first, err)
			}
			var coding, sre, attempts, turns int
			var state string
			err = pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM runtime_coding_checkpoints),
				(SELECT count(*) FROM runtime_decision_checkpoints), (SELECT count(*) FROM runtime_run_attempts),
				(SELECT count(*) FROM runtime_decision_turns), status FROM runs WHERE run_id=$1::uuid`, ref.RunID).
				Scan(&coding, &sre, &attempts, &turns, &state)
			if err != nil || coding != expected || attempts != expected || turns != expected || sre != 0 || state != string(run.StatusQueued) {
				t.Fatalf("unexpected store state: %d/%d/%d/%d/%s (%v)", coding, sre, attempts, turns, state, err)
			}
		})
	}
}
