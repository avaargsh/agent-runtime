package postgres_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/activities"
	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/startdispatch"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/avaargsh/agent-runtime/internal/workflows"
	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/worker"
	"go.temporal.io/sdk/workflow"
)

// Exact synthetic ACP #240 artifact at bd6a05c311fe9aab18bf73a0e9d6179d4bee4a56.
// The candidate is not a committed Workspace manifest or an ACP admission.
// Never derive trusted tenant, principal, or request digest from this object.
func incidentEvidenceFixture(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/incident_evidence_candidates.synthetic.json")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != "fe70f676898eba909e51a068faa97b9586cf27f49677723f8f2bdb3b8e2e3fa8" {
		t.Fatal("ACP incident candidate fixture bytes changed")
	}
	return raw
}

// Model an independently authenticated test-only RunIntent, not an actual
// ACP admission. Do not copy identity/authorization claims out of the input.
func incidentTestCommand(input []byte) (run.IntentStartRequest, run.PrincipalSnapshot) {
	command := testIntent()
	command.TenantID = "tenant-a"
	command.SessionID = "session-a"
	command.Input = input
	principal := trustedSnapshot()
	principal.ProjectID = "project-a"
	return command, principal
}

func TestIncidentEvidenceCandidateDurableBoundary(t *testing.T) {
	raw := incidentEvidenceFixture(t)
	for _, tc := range []struct {
		name  string
		input []byte
	}{
		{"candidate_only", raw},
		{"candidate_injected", []byte(fmt.Sprintf(`{"objective":"sre_incident_triage","service":"checkout","signal":"errors","evidence":%s}`, raw))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool, store := newTestStore(t)
			ctx := context.Background()
			command, principal := incidentTestCommand(tc.input)
			receipt, err := store.AcceptIntentWithPrincipal(ctx, command, principal)
			if err != nil || !receipt.Created {
				t.Fatalf("generic test Run acceptance: %+v %v", receipt, err)
			}
			restarted := postgres.New(pool)
			replay, err := restarted.AcceptIntentWithPrincipal(ctx, command, principal)
			if err != nil || replay.Created || replay.RunID != receipt.RunID || replay.WorkflowID != receipt.WorkflowID {
				t.Fatalf("restart changed Run identity: %+v %v", replay, err)
			}
			var sameInput bool
			if err := pool.QueryRow(ctx, "SELECT input=$2::jsonb FROM runs WHERE run_id=$1::uuid", receipt.RunID, string(tc.input)).Scan(&sameInput); err != nil || !sameInput {
				t.Fatalf("persisted candidate references differ: %v", err)
			}
			changed := command
			changed.Input = bytes.Replace(tc.input, []byte(`"size_bytes": 2181`), []byte(`"size_bytes": 2182`), 1)
			if bytes.Equal(changed.Input, tc.input) {
				t.Fatal("fixture mutation did not change asset reference")
			}
			if _, err := restarted.AcceptIntentWithPrincipal(ctx, changed, principal); !errors.Is(err, run.ErrIdempotencyConflict) {
				t.Fatalf("changed evidence accepted under prior request digest: %v", err)
			}
			if _, err := restarted.LookupIntent(ctx, "tenant-foreign", command.RunIntentID, command.RequestDigest); !errors.Is(err, run.ErrIntentNotFound) {
				t.Fatalf("foreign tenant could inspect candidate Run: %v", err)
			}
			ref := run.AcceptedDecisionRef{TenantID: receipt.TenantID, RunID: receipt.RunID, WorkflowID: receipt.WorkflowID,
				RunIntentID: receipt.RunIntentID, RequestDigest: receipt.RequestDigest}
			if _, err := restarted.PrepareAcceptedDecision(ctx, ref, "11111111-2222-4333-8444-555555555555"); !errors.Is(err, run.ErrDecisionPreparationDenied) {
				t.Fatalf("candidate became a business checkpoint: %v", err)
			}
			var status string
			var runs, outbox, attempts, turns, checkpoints int
			if err := pool.QueryRow(ctx, `
				SELECT (SELECT status FROM runs WHERE run_id=$1::uuid),
				       (SELECT count(*) FROM runs),
				       (SELECT count(*) FROM runtime_outbox),
				       (SELECT count(*) FROM runtime_run_attempts),
				       (SELECT count(*) FROM runtime_decision_turns),
				       (SELECT count(*) FROM runtime_decision_checkpoints)
			`, receipt.RunID).Scan(&status, &runs, &outbox, &attempts, &turns, &checkpoints); err != nil ||
				status != "QUEUED" || runs != 1 || outbox != 1 || attempts != 0 || turns != 0 || checkpoints != 0 {
				t.Fatalf("candidate allocated business state: %s %d/%d/%d/%d/%d %v", status, runs, outbox, attempts, turns, checkpoints, err)
			}
		})
	}
}

// An exact candidate must remain denied even after a real Temporal start
// commits, the ACK is lost and the dispatcher recovers by inspecting history.
// The delivery ACK proves start identity only, not business/Guard authority.
func TestIncidentEvidenceCandidateTemporalDenialAfterLostACK(t *testing.T) {
	if os.Getenv("RUNTIME_TEMPORAL_INTEGRATION") != "1" {
		t.Skip("actual Temporal server and PG integration only")
	}
	pool, store := newTestStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	command, principal := incidentTestCommand(incidentEvidenceFixture(t))
	receipt, err := store.AcceptIntentWithPrincipal(ctx, command, principal)
	if err != nil || !receipt.Created {
		t.Fatalf("generic test Run acceptance: %+v %v", receipt, err)
	}
	server, err := testsuite.StartDevServer(ctx, testsuite.DevServerOptions{
		CachedDownload: testsuite.CachedDownload{Version: "v1.10.0"}, LogLevel: "error",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	c := server.Client()
	w := worker.New(c, workflows.AcceptedDecisionQueue, worker.Options{})
	w.RegisterWorkflowWithOptions(workflows.AcceptedDecision, workflow.RegisterOptions{Name: workflows.AcceptedDecisionWorkflow})
	w.RegisterActivity(&activities.DecisionPreparation{Store: store})
	if err := w.Start(); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()

	lost := &lostStartACK{Client: c}
	ref := acceptedDecisionRef(receipt)
	// The repaired dispatcher refuses this mismatched input before leasing.
	// Preserve this test's historical-uncertain-start scenario: simulate a
	// pre-fix consumer that already leased and committed the wrong Workflow,
	// then verify the new dispatcher reconciles only its existing history.
	refused, err := startdispatch.DispatchAcceptedDecisionOnce(ctx, store, lost, ref, "incident-new", time.Minute, time.Millisecond)
	if !errors.Is(err, run.ErrDecisionPreparationDenied) || refused.Found || lost.calls != 0 {
		t.Fatalf("new invalid profile consumed an outbox or Temporal start: %+v %v", refused, err)
	}
	lease, found, err := store.ClaimRuntimeStart(ctx, "historical-incident", time.Minute)
	if err != nil || !found || lease.RunID != ref.RunID || lease.Attempt != 1 {
		t.Fatal("historical fixture lease unavailable")
	}
	_, err = lost.ExecuteWorkflow(ctx, client.StartWorkflowOptions{
		ID: ref.WorkflowID, TaskQueue: workflows.AcceptedDecisionQueue,
		WorkflowIDReusePolicy:                    enumspb.WORKFLOW_ID_REUSE_POLICY_REJECT_DUPLICATE,
		WorkflowIDConflictPolicy:                 enumspb.WORKFLOW_ID_CONFLICT_POLICY_FAIL,
		WorkflowExecutionErrorWhenAlreadyStarted: true, WorkflowExecutionTimeout: 5 * time.Minute,
	}, workflows.AcceptedDecisionWorkflow, ref)
	if err == nil || lost.calls != 1 {
		t.Fatal("historical lost ACK fixture failed")
	}
	if err := store.ReleaseRuntimeStart(ctx, lease, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	second, err := startdispatch.DispatchAcceptedDecisionOnce(ctx, postgres.New(pool), lost, ref, "incident-recover", time.Minute, time.Millisecond)
	if err != nil || !second.Delivered || second.RunID != receipt.RunID || second.ExecutionID == "" || lost.calls != 1 {
		t.Fatalf("recovery failed or attempted a second start: %+v %v", second, err)
	}
	var checkpoint run.DecisionCheckpoint
	err = c.GetWorkflow(ctx, receipt.WorkflowID, second.ExecutionID).Get(ctx, &checkpoint)
	var denied *temporal.ApplicationError
	if !errors.As(err, &denied) || denied.Type() != "DECISION_PREPARATION_DENIED" || !denied.NonRetryable() {
		t.Fatalf("candidate did not fail closed at the real Activity boundary: %v", err)
	}
	var status string
	var delivered, attempts, turns, checkpoints int
	if err := pool.QueryRow(ctx, `
		SELECT (SELECT status FROM runs WHERE run_id=$1::uuid),
		       (SELECT count(delivered_at) FROM runtime_outbox WHERE aggregate_id=$1::uuid),
		       (SELECT count(*) FROM runtime_run_attempts),
		       (SELECT count(*) FROM runtime_decision_turns),
		       (SELECT count(*) FROM runtime_decision_checkpoints)
	`, receipt.RunID).Scan(&status, &delivered, &attempts, &turns, &checkpoints); err != nil ||
		status != "QUEUED" || delivered != 1 || attempts != 0 || turns != 0 || checkpoints != 0 {
		t.Fatalf("start delivery was confused with business authorization: %s %d/%d/%d/%d %v", status, delivered, attempts, turns, checkpoints, err)
	}
	t.Log("INCIDENT_CANDIDATE_DENIAL_PASS: starts=1 delivered=1 attempts=0 turns=0 checkpoints=0; Runtime admission reconciliation still required")
}
