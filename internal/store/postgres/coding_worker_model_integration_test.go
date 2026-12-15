package postgres_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/startdispatch"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/worker"
	"go.temporal.io/sdk/workflow"
)

// The optional fixture exercises a real Worker and fixed synthetic model input.
// It is not an implementation of protected model/tool dispatch or a Run outcome.
func TestCodingWorkerRecordsFixedModelReceipt(t *testing.T) {
	if os.Getenv("RUNTIME_TEMPORAL_INTEGRATION") != "1" || os.Getenv("RUNTIME_CODING_MODEL_TEST") != "1" {
		t.Skip("requires explicitly provisioned local PostgreSQL, Temporal and Gateway model")
	}
	endpoint := os.Getenv("RUNTIME_CODING_MODEL_URL")
	t.Run("committed", func(t *testing.T) { runCodingWorkerCrashFixture(t, endpoint, false) })
	t.Run("unknown", func(t *testing.T) { runCodingWorkerCrashFixture(t, endpoint, true) })
}

// This deterministic HTTP response is synthetic. The Worker, PostgreSQL,
// Temporal and process SIGKILL are real; no inference or billing is claimed.
func TestCodingWorkerPersistsModelReceiptWithLocalHTTPFixture(t *testing.T) {
	if os.Getenv("RUNTIME_TEMPORAL_INTEGRATION") != "1" {
		t.Skip("requires real disposable PostgreSQL and Temporal")
	}
	for _, tc := range []struct {
		name          string
		beforeReceipt bool
	}{
		{"committed", false},
		{"unknown", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Method != http.MethodPost || req.URL.Path != "/v1/chat/completions" {
					http.Error(w, "unexpected fixture request", http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"model":"local-smollm2","choices":[{"finish_reason":"stop","message":{"content":"Hello!"}}],"usage":{"completion_tokens":3}}`)
			}))
			defer server.Close()
			runCodingWorkerCrashFixture(t, server.URL+"/v1/chat/completions", tc.beforeReceipt)
			if got := calls.Load(); got != 1 {
				t.Fatalf("observed %d HTTP calls, want one", got)
			}
		})
	}
}

func runCodingWorkerCrashFixture(t *testing.T, endpoint string, beforeReceipt bool) {
	if !validFixedModelEndpoint(endpoint) {
		t.Fatal("only the fixed loopback chat-completions endpoint is allowed")
	}
	pool, store := newTestStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	cmd := testIntent()
	cmd.Input = []byte(disposableCodingIssueFixture)
	receipt, err := store.AcceptIntentWithPrincipal(ctx, cmd, trustedSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	// Exercise the same existing-admission checks used by the external
	// driver; a wrong ACP Run must fail before the Worker or model starts.
	if _, err := validateExistingModelRun(ctx, pool, store, receipt.TenantID, receipt.RunIntentID, receipt.RequestDigest, "00000000-0000-4000-8000-000000000001"); err == nil {
		t.Fatal("different external Run identity accepted")
	}
	existing, err := validateExistingModelRun(ctx, pool, store, receipt.TenantID, receipt.RunIntentID, receipt.RequestDigest, receipt.RunID)
	if err != nil {
		t.Fatal(err)
	}
	runExistingModelWorkerRecovery(t, ctx, pool, store, existing, endpoint, beforeReceipt, false, "")
}

// This opt-in driver consumes an existing ACP-admitted Coding Issue Run in
// the dedicated external fixture database. It never calls AcceptIntent,
// reads Issue contents for prompting, or creates another Run. The model
// input remains the existing fixed greeting, not a business Coding task.
func TestExternalIssueModelWorkerRecovery(t *testing.T) {
	if os.Getenv("RUNTIME_EXTERNAL_ISSUE_MODEL_TEST") != "1" {
		t.Skip("requires an existing isolated ACP admission and local fixed model")
	}
	endpoint := os.Getenv("RUNTIME_CODING_MODEL_URL")
	if !validFixedModelEndpoint(endpoint) || !filepath.IsAbs(os.Getenv("RUNTIME_ISSUE_TEMPORAL_CLI")) {
		t.Fatal("external model fixture requires exact loopback endpoint and local Temporal CLI")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	pool := externalIssuePool(t, ctx)
	store := postgres.New(pool)
	tenant, intent, digest, runID := os.Getenv("RUNTIME_ISSUE_TENANT"), os.Getenv("RUNTIME_ISSUE_INTENT"), os.Getenv("RUNTIME_ISSUE_DIGEST"), os.Getenv("RUNTIME_ISSUE_RUN")
	receipt, err := validateExistingModelRun(ctx, pool, store, tenant, intent, digest, runID)
	if err != nil {
		t.Fatal(err)
	}
	runExistingModelWorkerRecovery(t, ctx, pool, store, receipt, endpoint, false, true, "")
	var runs, starts, delivered, attempts, turns, requests, receipts, effects int
	err = pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM runs),
		(SELECT count(*) FROM runtime_outbox WHERE event_type='RUN_START_REQUESTED'),
		(SELECT count(delivered_at) FROM runtime_outbox WHERE event_type='RUN_START_REQUESTED'),
		(SELECT count(*) FROM runtime_run_attempts),
		(SELECT count(*) FROM runtime_decision_turns),
		(SELECT count(*) FROM runtime_coding_model_requests),
		(SELECT count(*) FROM runtime_coding_model_receipts),
		(SELECT count(*) FROM runtime_execution_outbox)`).
		Scan(&runs, &starts, &delivered, &attempts, &turns, &requests, &receipts, &effects)
	if err != nil || runs != 1 || starts != 1 || delivered != 1 || attempts != 1 || turns != 1 || requests != 1 || receipts != 1 || effects != 0 {
		t.Fatalf("external model fixture duplicated identity or effects: %d/%d/%d/%d/%d/%d/%d/%d (%v)", runs, starts, delivered, attempts, turns, requests, receipts, effects, err)
	}
	t.Logf("EXTERNAL_ISSUE_MODEL_RECOVERY_PASS: same Run %s; one request and receipt; business state unchanged", runID)
}

// No admission or model work is performed by the read-only preflight.
// The shared fixture requires an exact fresh queued Run with its immutable
// principal and one pending start before it starts a disposable Worker.
func validateExistingModelRun(ctx context.Context, pool *pgxpool.Pool, store *postgres.Store, tenant, intent, digest, runID string) (run.IntentReceipt, error) {
	receipt, err := store.LookupIntent(ctx, tenant, intent, digest)
	if err != nil || receipt.RunID == "" || receipt.RunID != runID || receipt.WorkflowID != run.ACPWorkflowPrefix+runID {
		return run.IntentReceipt{}, errors.New("existing admission identity mismatch")
	}
	principal, err := store.GetRunPrincipalSnapshot(ctx, tenant, runID)
	if err != nil || principal.Validate() != nil {
		return run.IntentReceipt{}, errors.New("existing admission missing immutable principal")
	}
	var raw []byte
	var runs, starts, pending, attempts, turns, checkpoints, requests, receipts, effects int
	var status string
	err = pool.QueryRow(ctx, `SELECT input,status,
		(SELECT count(*) FROM runs),
		(SELECT count(*) FROM runtime_outbox WHERE event_type='RUN_START_REQUESTED'),
		(SELECT count(*) FROM runtime_outbox WHERE aggregate_id=$1::uuid AND tenant_id=$2 AND event_type='RUN_START_REQUESTED' AND delivered_at IS NULL),
		(SELECT count(*) FROM runtime_run_attempts),
		(SELECT count(*) FROM runtime_decision_turns),
		(SELECT count(*) FROM runtime_coding_checkpoints),
		(SELECT count(*) FROM runtime_coding_model_requests),
		(SELECT count(*) FROM runtime_coding_model_receipts),
		(SELECT count(*) FROM runtime_execution_outbox)
		FROM runs WHERE run_id=$1::uuid AND tenant_id=$2`, runID, tenant).
		Scan(&raw, &status, &runs, &starts, &pending, &attempts, &turns, &checkpoints, &requests, &receipts, &effects)
	if err != nil || status != "QUEUED" || runs != 1 || starts != 1 || pending != 1 || attempts != 0 ||
		turns != 0 || checkpoints != 0 || requests != 0 || receipts != 0 || effects != 0 {
		return run.IntentReceipt{}, errors.New("existing admission is not a fresh isolated Run")
	}
	if _, _, err := run.DecodeDisposableIssueInput(raw); err != nil {
		return run.IntentReceipt{}, errors.New("existing admission is not a typed disposable Issue")
	}
	return receipt, nil
}

func runExistingModelWorkerRecovery(t *testing.T, ctx context.Context, pool *pgxpool.Pool, store *postgres.Store, receipt run.IntentReceipt, endpoint string, beforeReceipt, external bool, localToolCrash string) {
	t.Helper()
	server, err := testsuite.StartDevServer(ctx, testsuite.DevServerOptions{
		CachedDownload: testsuite.CachedDownload{Version: "v1.10.0"},
		ExistingPath:   os.Getenv("RUNTIME_ISSUE_TEMPORAL_CLI"),
		DBFilename:     filepath.Join(t.TempDir(), "history.db"), LogLevel: "error",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	c := server.Client()
	defer c.Close()

	bound, err := startdispatch.DispatchOnce(ctx, store, c, "coding-model-probe", time.Minute, time.Millisecond)
	if err != nil || !bound.Delivered || bound.RunID != receipt.RunID || bound.ExecutionID == "" {
		t.Fatalf("start was not verified: %+v (%v)", bound, err)
	}
	tool, err := loadIssueMCPFixture()
	localTool := localToolCrash == "committed" || localToolCrash == "unknown"
	toolBeforeReceipt := localToolCrash == "unknown"
	if err != nil || (localToolCrash != "" && !localTool) || (localTool && (external || tool == nil)) ||
		(tool != nil && (beforeReceipt || (!external && !localTool))) {
		t.Fatal("invalid opt-in Issue MCP fixture")
	}
	marker := filepath.Join(t.TempDir(), "worker-crash-point")
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCodingModelWorkerChild$")
	child.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"RUNTIME_MODEL_WORKER_CHILD=1",
		"TEST_DATABASE_URL=" + os.Getenv("TEST_DATABASE_URL"),
		"RUNTIME_MODEL_SCHEMA=" + pool.Config().ConnConfig.RuntimeParams["search_path"],
		"RUNTIME_MODEL_TEMPORAL=" + server.FrontendHostPort(),
		"RUNTIME_MODEL_ENDPOINT=" + endpoint,
		"RUNTIME_MODEL_RUN_ID=" + bound.RunID,
		"RUNTIME_MODEL_EXECUTION_ID=" + bound.ExecutionID,
		"RUNTIME_MODEL_MARKER=" + marker,
		"RUNTIME_MODEL_BEFORE_RECEIPT=" + strconv.FormatBool(beforeReceipt),
	}
	if external {
		child.Env = append(child.Env, "RUNTIME_MODEL_EXTERNAL_CHILD=1",
			"RUNTIME_ISSUE_DATABASE_URL="+os.Getenv("RUNTIME_ISSUE_DATABASE_URL"))
	}
	if localTool {
		child.Env = append(child.Env, "RUNTIME_MODEL_LOCAL_TOOL_CHILD=1")
	}
	if tool != nil {
		for _, key := range issueMCPEnv {
			child.Env = append(child.Env, key+"="+os.Getenv(key))
		}
	}
	child.Stdout, child.Stderr = os.Stdout, os.Stderr
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- child.Wait() }()
	defer child.Process.Kill()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
waitForCommit:
	for {
		select {
		case err := <-done:
			t.Fatalf("first Worker exited before reaching the injection point: %v", err)
		case <-ctx.Done():
			t.Fatal("Worker did not reach the injection point")
		case <-tick.C:
			if _, err := os.Stat(marker); err == nil {
				break waitForCommit
			}
		}
	}
	var committedHash string
	var committedTokens int
	var committedAt time.Time
	var committedAttempt, committedTurn string
	err = pool.QueryRow(ctx, `SELECT m.output_sha256,m.output_tokens,m.recorded_at,cp.attempt_id::text,cp.turn_id::text
		FROM runtime_coding_model_receipts m JOIN runtime_coding_checkpoints cp USING (run_id)
		WHERE m.run_id=$1::uuid AND cp.execution_id=$2::uuid`, bound.RunID, bound.ExecutionID).
		Scan(&committedHash, &committedTokens, &committedAt, &committedAttempt, &committedTurn)
	if beforeReceipt {
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatalf("a receipt was visible before the intended crash: %v", err)
		}
	} else if err != nil || len(committedHash) != 64 || committedTokens <= 0 || committedAt.IsZero() || committedAttempt == "" || committedTurn == "" {
		t.Fatalf("model receipt marker preceded a valid database commit: %v", err)
	}
	// Read the exact persisted checkpoint independently of the killed Worker;
	// never call the allocator from the verifier.
	cp := run.CodingCheckpoint{
		AcceptedCodingRef: run.AcceptedCodingRef{TenantID: receipt.TenantID, RunID: receipt.RunID,
			WorkflowID: receipt.WorkflowID, RunIntentID: receipt.RunIntentID, RequestDigest: receipt.RequestDigest},
		ExecutionID: bound.ExecutionID,
	}
	err = pool.QueryRow(ctx, `SELECT attempt_id::text,turn_id::text,input_digest,policy_revision,config_digest
		FROM runtime_coding_checkpoints WHERE tenant_id=$1 AND run_id=$2::uuid AND execution_id=$3::uuid`,
		cp.TenantID, cp.RunID, cp.ExecutionID).
		Scan(&cp.AttemptID, &cp.TurnID, &cp.InputDigest, &cp.PolicyRevision, &cp.ConfigDigest)
	if err != nil {
		t.Fatalf("read persisted checkpoint: %v", err)
	}
	expected := postgres.ModelObservation{State: postgres.ModelObservationUnknown}
	if !beforeReceipt {
		expected = postgres.ModelObservation{
			State: postgres.ModelObservationRecorded,
			Receipt: postgres.ModelReceipt{
				OutputSHA256: committedHash, OutputTokens: committedTokens, RecordedAt: committedAt,
			},
		}
	}
	assertModelObservation(t, ctx, store, cp, expected.State, expected.Receipt)
	wrong := cp
	wrong.TenantID += "-other"
	if _, err := store.InspectDisposableModelObservation(ctx, wrong); !errors.Is(err, postgres.ErrModelReceiptDenied) {
		t.Fatalf("cross-tenant observation before crash: %v", err)
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	var killed *exec.ExitError
	if err := <-done; !errors.As(err, &killed) {
		t.Fatalf("expected killed Worker, got %v", err)
	}
	status, ok := killed.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("expected actual SIGKILL: %v", killed)
	}
	var committedTool postgres.IssueObservation
	if tool != nil {
		// The first process died after the model commit. A second OS process
		// reuses that model receipt, observes the tool response, and dies
		// before the receipt commit (synthetic UNKNOWN lane) or after it
		// (ACK-loss lane). The final Worker must never reissue the call.
		toolMarker := filepath.Join(t.TempDir(), "tool-crash-point")
		toolChild := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCodingModelWorkerChild$")
		toolChild.Env = append(append([]string{}, child.Env...), "RUNTIME_ISSUE_MCP_CRASH_MARKER="+toolMarker)
		if toolBeforeReceipt {
			toolChild.Env = append(toolChild.Env, "RUNTIME_ISSUE_MCP_CRASH_BEFORE_RECEIPT=true")
		}
		toolChild.Stdout, toolChild.Stderr = os.Stdout, os.Stderr
		if err := toolChild.Start(); err != nil {
			t.Fatal(err)
		}
		toolDone := make(chan error, 1)
		go func() { toolDone <- toolChild.Wait() }()
		defer toolChild.Process.Kill()
	waitForToolCommit:
		for {
			select {
			case err := <-toolDone:
				t.Fatalf("second Worker exited before tool crash point: %v", err)
			case <-ctx.Done():
				t.Fatal("second Worker did not reach tool crash point")
			case <-tick.C:
				if _, err := os.Stat(toolMarker); err == nil {
					break waitForToolCommit
				}
			}
		}
		committedTool, err = postgres.New(pool).InspectDisposableIssueObservation(ctx, cp)
		wantState := postgres.IssueObservationRecorded
		if toolBeforeReceipt {
			wantState = postgres.IssueObservationUnknown
		}
		if err != nil || committedTool.State != wantState || committedTool.ToolExecutionID == "" || committedTool.ReservedAt.IsZero() ||
			committedTool.RecordedAt.IsZero() != toolBeforeReceipt {
			t.Fatalf("tool marker did not bind the expected %s durable observation: %+v (%v)", wantState, committedTool, err)
		}
		if err := toolChild.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		var toolKilled *exec.ExitError
		if err := <-toolDone; !errors.As(err, &toolKilled) {
			t.Fatalf("expected killed tool Worker, got %v", err)
		}
		status, ok := toolKilled.Sys().(syscall.WaitStatus)
		if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
			t.Fatalf("expected actual tool SIGKILL: %v", toolKilled)
		}
	}
	w := newCodingModelWorker(c, pool, postgres.New(pool), bound, endpoint, "", false, tool)
	if err := w.Start(); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	var observation issueToolWorkflowResult
	runErr := c.GetWorkflow(ctx, receipt.WorkflowID, bound.ExecutionID).Get(ctx, &observation)
	completed := observation.ProbeResult
	// A new Store instance observes the same evidence after the real
	// replacement Worker finishes. These reads do not change the Run.
	observer := postgres.New(pool)
	assertModelObservation(t, ctx, observer, cp, expected.State, expected.Receipt)
	if _, err := observer.InspectDisposableModelObservation(ctx, wrong); !errors.Is(err, postgres.ErrModelReceiptDenied) {
		t.Fatalf("cross-tenant observation after recovery: %v", err)
	}
	t.Logf("RUNTIME_MODEL_OBSERVATION_RECOVERY_PASS: %s", expected.State)
	if beforeReceipt {
		var app *temporal.ApplicationError
		if !errors.As(runErr, &app) || app.Type() != "MODEL_RECEIPT_UNKNOWN" || !app.NonRetryable() {
			t.Fatalf("expected non-retryable MODEL_RECEIPT_UNKNOWN, not a business outcome: %v", runErr)
		}
		var state string
		var recorded, attempted, checkpoints, effects int
		err := pool.QueryRow(ctx, `SELECT status,
		  (SELECT count(*) FROM runtime_coding_model_receipts),
		  (SELECT count(*) FROM runtime_coding_model_requests m JOIN runtime_coding_checkpoints cp USING (run_id) WHERE m.run_id=$1::uuid AND cp.execution_id=$2::uuid),
		  (SELECT count(*) FROM runtime_coding_checkpoints WHERE run_id=$1::uuid AND execution_id=$2::uuid),
		  (SELECT count(*) FROM runtime_execution_outbox)
		  FROM runs WHERE run_id=$1::uuid`, bound.RunID, bound.ExecutionID).
			Scan(&state, &recorded, &attempted, &checkpoints, &effects)
		if err != nil || state != "QUEUED" || recorded != 0 || attempted != 1 || checkpoints != 1 || effects != 0 {
			t.Fatalf("unknown model outcome mutated business state or issued another request: %s/%d/%d/%d/%d (%v)",
				state, recorded, attempted, checkpoints, effects, err)
		}
		t.Log("Replacement Worker retained MODEL_RECEIPT_UNKNOWN and made no new model request.")
		return
	}
	if toolBeforeReceipt {
		var app *temporal.ApplicationError
		if !errors.As(runErr, &app) || app.Type() != "MCP_RECEIPT_UNKNOWN" || !app.NonRetryable() || observation.Tool != nil {
			t.Fatalf("expected non-retryable MCP_RECEIPT_UNKNOWN, not a business outcome: %v", runErr)
		}
	} else {
		if runErr != nil {
			t.Fatal(runErr)
		}
		if completed.RunID != receipt.RunID || completed.ExecutionID != bound.ExecutionID ||
			completed.AttemptID != committedAttempt || completed.TurnID != committedTurn {
			t.Fatalf("fixture completion binding changed: %+v", completed)
		}
	}
	var hash, state string
	var tokens, count, effects, requested int
	var recordedAt time.Time
	err = pool.QueryRow(ctx, `
		SELECT f.output_sha256,f.output_tokens,f.recorded_at,r.status,
		  (SELECT count(*) FROM runtime_coding_model_receipts),
		  (SELECT count(*) FROM runtime_execution_outbox),
		  (SELECT count(*) FROM runtime_coding_model_requests)
		FROM runtime_coding_model_receipts f JOIN runs r ON r.run_id=f.run_id
		JOIN runtime_coding_checkpoints cp ON cp.run_id=f.run_id
		WHERE f.run_id=$1::uuid AND cp.execution_id=$2::uuid
		  AND cp.attempt_id=$3::uuid AND cp.turn_id=$4::uuid`,
		cp.RunID, cp.ExecutionID, cp.AttemptID, cp.TurnID).Scan(&hash, &tokens, &recordedAt, &state, &count, &effects, &requested)
	if err != nil || hash != committedHash || tokens != committedTokens || !recordedAt.Equal(committedAt) || state != "QUEUED" || count != 1 || effects != 0 || requested != 1 {
		t.Fatalf("unexpected model receipt or side-effect state: hash=%q tokens=%d state=%s count=%d effects=%d requested=%d (%v)",
			hash, tokens, state, count, effects, requested, err)
	}
	t.Logf("Replacement Worker reused one durable v20 model receipt (%d generated tokens); business Run remains QUEUED.", tokens)
	t.Logf("RUNTIME_MODEL_RECEIPT_BOUND: run_id=%s output_sha256=%s", receipt.RunID, hash)
	if tool != nil {
		var raw []byte
		if err := pool.QueryRow(ctx, "SELECT input FROM runs WHERE run_id=$1::uuid", receipt.RunID).Scan(&raw); err != nil {
			t.Fatal("MCP source readback unavailable")
		}
		issue, _, err := run.DecodeDisposableIssueInput(raw)
		persisted, readErr := observer.InspectDisposableIssueObservation(ctx, cp)
		if err != nil || readErr != nil || persisted != committedTool || persisted.IssueDigest != issue.IssueSnapshotDigest {
			t.Fatal("tool recovery changed the durable observation after Worker SIGKILL")
		}
		wantReceipts := 1
		if toolBeforeReceipt {
			wantReceipts = 0
		}
		var toolRequests, toolReceipts int
		if err := pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM runtime_coding_issue_requests), (SELECT count(*) FROM runtime_coding_issue_receipts)").Scan(&toolRequests, &toolReceipts); err != nil || toolRequests != 1 || toolReceipts != wantReceipts {
			t.Fatalf("tool recovery changed durable facts: %d/%d (%v)", toolRequests, toolReceipts, err)
		}
		if toolBeforeReceipt {
			t.Logf("RUNTIME_ISSUE_MCP_SIGKILL_RECOVERY_PASS: tool_execution_id=%s state=UNKNOWN", persisted.ToolExecutionID)
		} else {
			if observation.Tool == nil || *observation.Tool != (issueToolReceipt{RunID: completed.RunID, AttemptID: completed.AttemptID, TurnID: completed.TurnID, IssueDigest: issue.IssueSnapshotDigest, ToolExecutionID: persisted.ToolExecutionID}) {
				t.Fatal("MCP Workflow result did not reuse the durable receipt after tool Worker SIGKILL")
			}
			t.Logf("RUNTIME_ISSUE_MCP_RECEIPT_PASS: run_id=%s attempt_id=%s turn_id=%s issue_digest=%s tool_execution_id=%s", completed.RunID, completed.AttemptID, completed.TurnID, issue.IssueSnapshotDigest, persisted.ToolExecutionID)
			t.Logf("RUNTIME_ISSUE_MCP_SIGKILL_RECOVERY_PASS: tool_execution_id=%s state=RECORDED", persisted.ToolExecutionID)
		}
	} else if observation.Tool != nil {
		t.Fatal("MCP observation unexpectedly enabled")
	}

}

func newCodingModelWorker(c client.Client, pool *pgxpool.Pool, store *postgres.Store, bound startdispatch.Result, endpoint, marker string, beforeReceipt bool, tool *issueMCPFixture) worker.Worker {
	w := worker.New(c, startdispatch.DevelopmentQueue, worker.Options{})
	if tool == nil {
		w.RegisterWorkflowWithOptions(startdispatch.AdmissionProbe, workflow.RegisterOptions{Name: startdispatch.DevelopmentWorkflow})
	} else {
		w.RegisterWorkflowWithOptions(issueModelAndToolProbe, workflow.RegisterOptions{Name: startdispatch.DevelopmentWorkflow})
		w.RegisterActivityWithOptions(func(ctx context.Context, input startdispatch.ProbeInput, bound startdispatch.ProbeResult) (issueToolReceipt, error) {
			return tool.observe(ctx, pool, store, input, bound)
		}, activity.RegisterOptions{Name: "ReadDisposableIssueSnapshot"})
	}
	w.RegisterActivityWithOptions(func(ctx context.Context, input startdispatch.ProbeInput) (startdispatch.ProbeResult, error) {
		info := activity.GetInfo(ctx)
		if info.WorkflowType == nil || info.WorkflowType.Name != startdispatch.DevelopmentWorkflow ||
			info.WorkflowExecution.ID != input.WorkflowID {
			return startdispatch.ProbeResult{}, startdispatch.ErrExecutionConflict
		}
		full, err := store.PrepareDisposableCoding(ctx, run.AcceptedCodingRef{
			TenantID: input.TenantID, RunID: input.RunID, WorkflowID: input.WorkflowID,
			RunIntentID: input.RunIntentID, RequestDigest: input.RequestDigest,
		}, info.WorkflowExecution.RunID)
		if err != nil {
			return startdispatch.ProbeResult{}, err
		}
		checkpoint := startdispatch.ProbeResult{RunID: full.RunID, ExecutionID: full.ExecutionID,
			AttemptID: full.AttemptID, TurnID: full.TurnID}
		if !bound.Delivered || checkpoint.RunID != bound.RunID || checkpoint.ExecutionID != bound.ExecutionID {
			return checkpoint, errors.New("fixed model fixture did not receive the verified start binding")
		}
		_, err = store.ReadDisposableModelReceipt(ctx, full)
		if err == nil {
			return checkpoint, nil
		}
		if !errors.Is(err, postgres.ErrModelReceiptAbsent) {
			return checkpoint, err
		}
		// The existing opt-in fixture requires a committed one-shot marker.
		// It is not a permission grant. Denied reads never reach this path.
		reserved, err := store.ReserveDisposableModelObservation(ctx, full)
		if err != nil {
			return checkpoint, err
		}
		if !reserved {
			if _, err := store.ReadDisposableModelReceipt(ctx, full); err == nil {
				return checkpoint, nil
			} else if !errors.Is(err, postgres.ErrModelReceiptAbsent) {
				return checkpoint, err
			}
			// A prior dispatch exists without a durable receipt. A missing row is
			// not proof the external provider did nothing. Do not invoke it again.
			return checkpoint, temporal.NewNonRetryableApplicationError(
				"fixed model request requires reconciliation", "MODEL_RECEIPT_UNKNOWN", nil)
		}
		digest, tokens, err := callFixedLocalModel(ctx, endpoint)
		if err != nil {
			return checkpoint, err
		}
		if beforeReceipt {
			return pauseCodingModelWorker(ctx, marker, checkpoint)
		}
		_, err = store.RecordDisposableModelReceipt(ctx, full, digest, tokens)
		if err != nil || marker == "" {
			return checkpoint, err
		}
		return pauseCodingModelWorker(ctx, marker, checkpoint)
	}, activity.RegisterOptions{Name: "BindAdmissionProbe"})
	return w
}

func pauseCodingModelWorker(ctx context.Context, marker string, checkpoint startdispatch.ProbeResult) (startdispatch.ProbeResult, error) {
	if err := os.WriteFile(marker, []byte("ready"), 0600); err != nil {
		return checkpoint, err
	}
	<-ctx.Done()
	return checkpoint, ctx.Err()
}

func TestCodingModelWorkerChild(t *testing.T) {
	if os.Getenv("RUNTIME_MODEL_WORKER_CHILD") != "1" {
		t.Skip("subprocess only")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var pool *pgxpool.Pool
	if os.Getenv("RUNTIME_MODEL_EXTERNAL_CHILD") == "1" {
		// Reuse the strict dedicated runtime72_disposable DSN validator.
		pool = externalIssuePool(t, ctx)
	} else {
		cfg, err := pgxpool.ParseConfig(os.Getenv("TEST_DATABASE_URL"))
		if err != nil || cfg.ConnConfig.Host != "127.0.0.1" {
			t.Fatal("model child requires the disposable loopback database")
		}
		schema := os.Getenv("RUNTIME_MODEL_SCHEMA")
		if !strings.HasPrefix(schema, "test_runtime_") {
			t.Fatal("model child requires the isolated parent test schema")
		}
		cfg.ConnConfig.RuntimeParams["search_path"] = schema
		pool, err = pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
	}
	temporalAddress := os.Getenv("RUNTIME_MODEL_TEMPORAL")
	marker := os.Getenv("RUNTIME_MODEL_MARKER")
	if !strings.HasPrefix(temporalAddress, "127.0.0.1:") || !filepath.IsAbs(marker) {
		t.Fatal("model child requires the local Temporal server and a private marker path")
	}
	c, err := client.DialContext(ctx, client.Options{HostPort: temporalAddress})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	bound := startdispatch.Result{Delivered: true, RunID: os.Getenv("RUNTIME_MODEL_RUN_ID"), ExecutionID: os.Getenv("RUNTIME_MODEL_EXECUTION_ID")}
	tool, err := loadIssueMCPFixture()
	if err != nil || (tool != nil && os.Getenv("RUNTIME_MODEL_EXTERNAL_CHILD") != "1" &&
		os.Getenv("RUNTIME_MODEL_LOCAL_TOOL_CHILD") != "1") {
		t.Fatal("invalid MCP Worker fixture")
	}
	w := newCodingModelWorker(c, pool, postgres.New(pool), bound, os.Getenv("RUNTIME_MODEL_ENDPOINT"), marker, os.Getenv("RUNTIME_MODEL_BEFORE_RECEIPT") == "true", tool)
	if err := w.Start(); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	<-ctx.Done()
	t.Fatal("model Worker was not killed")
}

func validFixedModelEndpoint(value string) bool {
	endpoint, err := url.Parse(value)
	if err != nil || endpoint.Scheme != "http" || endpoint.Hostname() != "127.0.0.1" ||
		endpoint.User != nil || endpoint.Opaque != "" || endpoint.RawPath != "" || endpoint.RawQuery != "" ||
		endpoint.ForceQuery || strings.Contains(value, "#") || endpoint.Path != "/v1/chat/completions" {
		return false
	}
	port, err := strconv.Atoi(endpoint.Port())
	return err == nil && port >= 1 && port <= 65535
}

func callFixedLocalModel(ctx context.Context, endpoint string) (string, int, error) {
	if !validFixedModelEndpoint(endpoint) {
		return "", 0, errors.New("refusing a non-fixture model endpoint")
	}
	const payload = `{"model":"local-smollm2","messages":[{"role":"user","content":"Write a short greeting."}],"max_tokens":24,"temperature":0}`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(payload))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || resp.StatusCode != http.StatusOK || len(raw) > 65536 {
		return "", 0, errors.New("fixed model fixture did not receive a bounded successful response")
	}
	var out struct {
		Model   string `json:"model"`
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Content   string            `json:"content"`
				ToolCalls []json.RawMessage `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if json.Unmarshal(raw, &out) != nil || out.Model != "local-smollm2" || len(out.Choices) != 1 ||
		out.Choices[0].FinishReason != "stop" || len(out.Choices[0].Message.ToolCalls) != 0 || strings.TrimSpace(out.Choices[0].Message.Content) == "" ||
		out.Usage.CompletionTokens <= 0 || out.Usage.CompletionTokens > 24 {
		return "", 0, errors.New("fixed model fixture received invalid generated content or usage")
	}
	digest := sha256.Sum256([]byte(out.Choices[0].Message.Content))
	return hex.EncodeToString(digest[:]), out.Usage.CompletionTokens, nil
}
