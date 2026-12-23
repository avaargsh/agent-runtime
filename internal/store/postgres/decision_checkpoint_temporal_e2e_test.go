package postgres_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/activities"
	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/avaargsh/agent-runtime/internal/tracecontext"
	"github.com/avaargsh/agent-runtime/internal/workflows"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel/baggage"
	"go.opentelemetry.io/otel/propagation"
	commonpb "go.temporal.io/api/common/v1"
	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/converter"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/worker"
	"go.temporal.io/sdk/workflow"
	"google.golang.org/protobuf/proto"
)

const (
	recoveryTraceParent    = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	recoveryMetadataCanary = "trace-metadata-must-not-enter-history"
)

func checkCheckpointTrace(ctx context.Context, want string) error {
	if want == "" {
		return nil
	}
	if got := tracecontext.TraceParent(ctx); got != want {
		return fmt.Errorf("checkpoint Activity traceparent = %q, want %q", got, want)
	}
	if baggage.FromContext(ctx).Len() != 0 {
		return errors.New("baggage leaked into checkpoint Activity")
	}
	state := propagation.MapCarrier{}
	propagation.TraceContext{}.Inject(ctx, state)
	if state.Get("tracestate") != "" {
		return errors.New("tracestate leaked into checkpoint Activity")
	}
	return nil
}

// The child deliberately blocks ONLY after the real PostgreSQL transaction
// has committed and before returning the Activity result. The parent uses
// SIGKILL, not a simulated error or a graceful shutdown.
func TestAcceptedDecisionCheckpointWorkerProcess(t *testing.T) {
	if os.Getenv("RUNTIME_CHECKPOINT_WORKER") != "1" {
		t.Skip("subprocess helper, enabled only by real Temporal test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	dsn, schema := os.Getenv("TEST_DATABASE_URL"), os.Getenv("RUNTIME_CHECKPOINT_SCHEMA")
	addr, marker := os.Getenv("RUNTIME_CHECKPOINT_TEMPORAL"), os.Getenv("RUNTIME_CHECKPOINT_MARKER")
	if dsn == "" || schema == "" || addr == "" || marker == "" {
		t.Fatal("missing isolated subprocess configuration")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	c, err := client.Dial(tracecontext.ClientOptions(addr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	w := worker.New(c, workflows.AcceptedDecisionQueue, worker.Options{})
	w.RegisterWorkflowWithOptions(workflows.AcceptedDecision, workflow.RegisterOptions{Name: workflows.AcceptedDecisionWorkflow})
	preparation := &activities.DecisionPreparation{Store: postgres.New(pool)}
	w.RegisterActivityWithOptions(func(ctx context.Context, ref run.AcceptedDecisionRef) (run.DecisionCheckpoint, error) {
		if err := checkCheckpointTrace(ctx, os.Getenv("RUNTIME_CHECKPOINT_TRACEPARENT")); err != nil {
			return run.DecisionCheckpoint{}, err
		}
		checkpoint, err := preparation.PrepareAcceptedDecision(ctx, ref)
		if err != nil {
			return run.DecisionCheckpoint{}, err
		}
		if err := os.WriteFile(marker, []byte(checkpoint.TurnID), 0600); err != nil {
			return run.DecisionCheckpoint{}, err
		}
		<-ctx.Done()
		return run.DecisionCheckpoint{}, ctx.Err()
	}, activity.RegisterOptions{Name: "PrepareAcceptedDecision"})
	if err := w.Start(); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	<-ctx.Done()
	t.Fatal("checkpoint worker was not killed")
}

func TestAcceptedDecisionCheckpointSurvivesWorkerSIGKILL(t *testing.T) {
	if os.Getenv("RUNTIME_TEMPORAL_INTEGRATION") != "1" {
		t.Skip("real Temporal and PostgreSQL CI only")
	}
	if os.Getenv("TEST_DATABASE_URL") == "" {
		t.Fatal("real Temporal test requires PostgreSQL")
	}
	pool, store := newTestStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	const canary = "payments-checkpoint-canary-not-in-history"
	command := testIntent()
	command.Input = []byte(`{"objective":"sre_incident_triage","service":"` + canary + `","signal":"latency"}`)
	receipt, err := store.AcceptIntentWithPrincipal(ctx, command, trustedSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	ref := run.AcceptedDecisionRef{TenantID: receipt.TenantID, RunID: receipt.RunID,
		WorkflowID: receipt.WorkflowID, RunIntentID: receipt.RunIntentID, RequestDigest: receipt.RequestDigest}
	path := t.TempDir()
	ctx = propagation.TraceContext{}.Extract(ctx, propagation.MapCarrier{
		"traceparent": recoveryTraceParent,
		"tracestate":  "vendor=" + recoveryMetadataCanary,
	})
	bag, err := baggage.Parse("credential=" + recoveryMetadataCanary)
	if err != nil {
		t.Fatal(err)
	}
	ctx = baggage.ContextWithBaggage(ctx, bag)
	options := tracecontext.ClientOptions("")
	server, err := testsuite.StartDevServer(ctx, testsuite.DevServerOptions{
		ClientOptions:  &options,
		CachedDownload: testsuite.CachedDownload{Version: "v1.10.0"},
		DBFilename:     filepath.Join(path, "history.db"),
		LogLevel:       "error",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	c := server.Client()
	defer c.Close()
	execution, err := c.ExecuteWorkflow(ctx, client.StartWorkflowOptions{
		ID:                                       ref.WorkflowID,
		TaskQueue:                                workflows.AcceptedDecisionQueue,
		WorkflowIDReusePolicy:                    enumspb.WORKFLOW_ID_REUSE_POLICY_REJECT_DUPLICATE,
		WorkflowIDConflictPolicy:                 enumspb.WORKFLOW_ID_CONFLICT_POLICY_FAIL,
		WorkflowExecutionErrorWhenAlreadyStarted: true,
		WorkflowExecutionTimeout:                 2 * time.Minute,
	}, workflows.AcceptedDecisionWorkflow, ref)
	if err != nil {
		t.Fatal(err)
	}
	recoverAcceptedDecisionWorker(t, ctx, pool, c, server.FrontendHostPort(), ref, execution.GetRunID(),
		os.Getenv("TEST_DATABASE_URL"), pool.Config().ConnConfig.RuntimeParams["search_path"], canary)
}

// Reuse this actual process-kill gate for both local accepted fixture and
// the externally accepted OAuth ACP Run. It never creates another Run or
// starts another Workflow.
func recoverAcceptedDecisionWorker(t *testing.T, ctx context.Context, pool *pgxpool.Pool, c client.Client,
	frontend string, ref run.AcceptedDecisionRef, executionID, dsn, schema, canary string,
) run.DecisionCheckpoint {
	t.Helper()
	path := t.TempDir()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(path, "checkpoint-committed")
	wantTrace := tracecontext.TraceParent(ctx)
	child := exec.CommandContext(ctx, bin, "-test.run=^TestAcceptedDecisionCheckpointWorkerProcess$", "-test.v")
	child.Env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"),
		"TEST_DATABASE_URL=" + dsn,
		"RUNTIME_CHECKPOINT_WORKER=1", "RUNTIME_CHECKPOINT_SCHEMA=" + schema,
		"RUNTIME_CHECKPOINT_TEMPORAL=" + frontend, "RUNTIME_CHECKPOINT_MARKER=" + marker,
		"RUNTIME_CHECKPOINT_TRACEPARENT=" + wantTrace,
	}
	logFile, err := os.Create(filepath.Join(path, "worker.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	child.Stdout, child.Stderr = logFile, logFile
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	}()
	var turn []byte
	until := time.Now().Add(30 * time.Second)
	for time.Now().Before(until) {
		turn, err = os.ReadFile(marker)
		if err == nil && len(turn) != 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(turn) == 0 {
		t.Fatal("real Worker did not commit checkpoint before fault injection")
	}
	var committedAttempt, committedTurn, committedDigest string
	if err := pool.QueryRow(ctx, "SELECT attempt_id::text,turn_id::text,input_digest FROM runtime_decision_checkpoints WHERE run_id=$1::uuid", ref.RunID).
		Scan(&committedAttempt, &committedTurn, &committedDigest); err != nil || committedTurn != string(turn) {
		t.Fatalf("child marker was not backed by durable checkpoint: %v", err)
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	killErr := child.Wait()
	waited = true
	var exit *exec.ExitError
	if !errors.As(killErr, &exit) || exit.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("expected real SIGKILL: %v", killErr)
	}
	// The replacement worker uses actual Activity implementation, with no
	// fault hook. Temporal retries the same logical preparation after timeout.
	w := worker.New(c, workflows.AcceptedDecisionQueue, worker.Options{})
	w.RegisterWorkflowWithOptions(workflows.AcceptedDecision, workflow.RegisterOptions{Name: workflows.AcceptedDecisionWorkflow})
	preparation := &activities.DecisionPreparation{Store: postgres.New(pool)}
	recoveredAttempt := make(chan int32, 1)
	if wantTrace == "" {
		w.RegisterActivity(preparation)
	} else {
		w.RegisterActivityWithOptions(func(ctx context.Context, ref run.AcceptedDecisionRef) (run.DecisionCheckpoint, error) {
			if err := checkCheckpointTrace(ctx, wantTrace); err != nil {
				return run.DecisionCheckpoint{}, err
			}
			attempt := activity.GetInfo(ctx).Attempt
			if attempt < 2 {
				return run.DecisionCheckpoint{}, errors.New("replacement Worker did not retry the original Activity")
			}
			checkpoint, err := preparation.PrepareAcceptedDecision(ctx, ref)
			if err == nil {
				select {
				case recoveredAttempt <- attempt:
				default:
				}
			}
			return checkpoint, err
		}, activity.RegisterOptions{Name: "PrepareAcceptedDecision"})
		w.RegisterActivityWithOptions(preparation.CancelPreparedDecision, activity.RegisterOptions{Name: "CancelPreparedDecision"})
	}
	if err := w.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if w != nil {
			w.Stop()
		}
	}()
	var result run.DecisionCheckpoint
	queryDeadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(queryDeadline) {
		value, err := c.QueryWorkflow(ctx, ref.WorkflowID, executionID, workflows.AcceptedDecisionCheckpointQuery)
		if err == nil && value.Get(&result) == nil && result.Phase == run.DecisionWaitingAuthority {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	desc, err := c.DescribeWorkflowExecution(ctx, ref.WorkflowID, executionID)
	if err != nil || desc.GetWorkflowExecutionInfo().GetStatus() != enumspb.WORKFLOW_EXECUTION_STATUS_RUNNING {
		t.Fatalf("business Workflow did not remain paused at authority gate: %v", err)
	}
	if result.AcceptedDecisionRef != ref || result.AttemptID != committedAttempt || result.TurnID != committedTurn ||
		result.InputDigest != committedDigest || result.ExecutionID != executionID ||
		result.Phase != run.DecisionWaitingAuthority {
		t.Fatalf("crash recovery changed committed business checkpoint: %+v", result)
	}
	var checkpoints, turns, attempts int
	var status string
	if err := pool.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM runtime_decision_checkpoints),
		       (SELECT count(*) FROM runtime_decision_turns),
		       (SELECT count(*) FROM runtime_run_attempts),
		       (SELECT status FROM runs WHERE run_id=$1::uuid)
	`, ref.RunID).Scan(&checkpoints, &turns, &attempts, &status); err != nil ||
		checkpoints != 1 || turns != 1 || attempts != 1 || status != "RUNNING" {
		t.Fatalf("recovery duplicated state or forged business success: %d/%d/%d/%s %v", checkpoints, turns, attempts, status, err)
	}
	if wantTrace != "" {
		select {
		case attempt := <-recoveredAttempt:
			t.Logf("same traceparent recovered on Activity attempt %d after SIGKILL", attempt)
		default:
			t.Fatal("missing trace-preserving replacement Worker attempt")
		}
	}
	seenStartTrace, seenActivityTrace := false, false
	checkHeader := func(header *commonpb.Header) {
		t.Helper()
		var got string
		payload := header.GetFields()["runtime.traceparent.v1"]
		if payload == nil || converter.GetDefaultDataConverter().FromPayload(payload, &got) != nil || got != wantTrace {
			t.Fatal("missing or changed traceparent in real Temporal history")
		}
	}
	history := c.GetWorkflowHistory(ctx, ref.WorkflowID, executionID, false, enumspb.HISTORY_EVENT_FILTER_TYPE_ALL_EVENT)
	for history.HasNext() {
		event, err := history.Next()
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := proto.Marshal(event)
		if err != nil || bytes.Contains(encoded, []byte(canary)) {
			t.Fatal("raw business input escaped into Temporal history")
		}
		if wantTrace != "" {
			if bytes.Contains(encoded, []byte(recoveryMetadataCanary)) {
				t.Fatal("opaque trace metadata escaped into Temporal history")
			}
			if started := event.GetWorkflowExecutionStartedEventAttributes(); started != nil {
				checkHeader(started.GetHeader())
				seenStartTrace = true
			}
			if scheduled := event.GetActivityTaskScheduledEventAttributes(); scheduled != nil && scheduled.GetActivityType().GetName() == "PrepareAcceptedDecision" {
				checkHeader(scheduled.GetHeader())
				seenActivityTrace = true
			}
		}
	}
	if wantTrace != "" && (!seenStartTrace || !seenActivityTrace) {
		t.Fatal("real history lacks Workflow start or Activity trace header")
	}
	// In the source-pinned external ACP gate, run the independently built
	// Decision acceptance driver while this exact recovered business Turn
	// is still RUNNING. The driver uses real network authority, not local
	// fixture claims, and may not update Runtime lifecycle or execute effects.
	if os.Getenv("RUNTIME_EXTERNAL_LIVE_DECISION") == "1" {
		binary := os.Getenv("DECISION_EXTERNAL_LIVE_CORE_BIN")
		if binary == "" {
			t.Fatal("missing independent Decision Core acceptance binary")
		}
		verify := exec.CommandContext(ctx, binary, "-test.v", "-test.run=^TestExternalLiveDecisionCore$", "-test.timeout=200s")
		verify.Env = []string{
			"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"),
			"DECISION_EXTERNAL_LIVE_CORE=1",
			"DECISION_LIVE_TENANT=" + ref.TenantID, "DECISION_LIVE_RUN=" + ref.RunID,
			"DECISION_LIVE_INVOCATION=" + result.TurnID,
		}
		for _, name := range []string{"DECISION_LIVE_AGENT", "DECISION_LIVE_ROOTS",
			"DECISION_LIVE_CLIENT_CA", "DECISION_LIVE_CLIENT_CERT", "DECISION_LIVE_CLIENT_KEY",
			"DECISION_LIVE_ACP_PUBLIC_KEY", "DECISION_LIVE_RUNTIME_ORIGIN",
			"DECISION_LIVE_ACP_ORIGIN", "DECISION_LIVE_DATABASE_URL"} {
			value := os.Getenv(name)
			if value == "" {
				t.Fatalf("missing independent Decision driver configuration %s", name)
			}
			verify.Env = append(verify.Env, name+"="+value)
		}
		// Pass an independently compiled Guard test driver to the already
		// isolated Decision process. This test-only path never passes
		// Runtime or Guard database credentials to one another.
		if guardBin := os.Getenv("DECISION_LIVE_GUARD_BIN"); guardBin != "" {
			verify.Env = append(verify.Env, "DECISION_LIVE_GUARD_BIN="+guardBin)
		}
		// Exact scoped test-only cross-process endpoints for the original
		// accepted ACP Run. Runtime never reads the Guard private key or
		// alters authority decisions: it only forwards encrypted fixture
		// paths and URLs to the independent Decision/Guard test process.
		for _, name := range []string{
			"DECISION_TRUSTED_TURN_BIN",
			"DECISION_LIVE_SLI_SRE_BIN", "DECISION_LIVE_SLI_PROM_BIN",
			"GUARD_EXTERNAL_METRICS_EFFECT", "GUARD_EXTERNAL_KNOWN_READ", "DECISION_LIVE_FORMAL_REVIEWER_GRANT", "DECISION_LIVE_GUARD_BOUND_CONFIG", "DECISION_LIVE_GUARD_BOUND_EXPECTED_ACP_SUBJECT", "DECISION_LIVE_GUARD_BOUND_EXPECTED_ACP_ACTOR",
			"DECISION_LIVE_GUARD_COMPOSED_RUNTIME_ORIGIN",
			"DECISION_LIVE_GUARD_COMPOSED_RUNTIME_PEER",
			"DECISION_LIVE_GUARD_COMPOSED_RUNTIME_ROOTS",
			"DECISION_LIVE_GUARD_COMPOSED_RUNTIME_CERT",
			"DECISION_LIVE_GUARD_COMPOSED_RUNTIME_KEY",
			"DECISION_LIVE_GUARD_COMPOSED_EXECUTION_ORIGIN",
			"DECISION_LIVE_GUARD_COMPOSED_EXECUTION_PEER",
			"DECISION_LIVE_GUARD_COMPOSED_EXECUTION_ROOTS",
			"DECISION_LIVE_GUARD_COMPOSED_EXECUTION_CERT",
			"DECISION_LIVE_GUARD_COMPOSED_EXECUTION_KEY",
			"DECISION_LIVE_GUARD_COMPOSED_SUBJECT",
			"DECISION_LIVE_GUARD_COMPOSED_ACTOR",
			"DECISION_LIVE_GUARD_COMPOSED_WORKLOAD",
			"DECISION_LIVE_GUARD_COMPOSED_ACP_ORIGIN",
			"DECISION_LIVE_GUARD_COMPOSED_ACP_PEER",
			"DECISION_LIVE_GUARD_COMPOSED_ACP_ROOTS",
			"DECISION_LIVE_GUARD_COMPOSED_ACP_CERT",
			"DECISION_LIVE_GUARD_COMPOSED_ACP_KEY",
			"DECISION_LIVE_GUARD_COMPOSED_SYNC_DIR",
		} {
			if value := os.Getenv(name); value != "" {
				verify.Env = append(verify.Env, name+"="+value)
			}
		}
		var output []byte
		var err error
		if os.Getenv("RUNTIME_EXTERNAL_LIVE_CONTINUATION") == "1" {
			w.Stop()
			w = nil
			w, result, output = recoverLiveDecisionContinuation(t, ctx, pool, c, frontend, result, dsn, schema, verify)
		} else {
			output, err = verify.CombinedOutput()
		}
		if err != nil || !bytes.Contains(output, []byte("--- PASS: TestExternalLiveDecisionCore ")) {
			t.Fatalf("actual same-Run Decision Core gate failed: %v %s", err, output)
		}
		t.Logf("same-Run independent Decision Core evidence:\n%s", output)
	}
	if os.Getenv("GUARD_EXTERNAL_KNOWN_READ") == "1" {
		if result.Phase != run.KnownReadCommitted {
			t.Fatal("positive result workflow incomplete")
		}
		if err := pool.QueryRow(ctx, "SELECT status FROM runs WHERE run_id=$1::uuid", ref.RunID).Scan(&status); err != nil || status != "SUCCEEDED" {
			t.Fatalf("actual terminal state %s %v", status, err)
		}
		return result
	}
	if err := c.CancelWorkflow(ctx, ref.WorkflowID, executionID); err != nil {
		t.Fatal(err)
	}
	var canceled *temporal.CanceledError
	if err := c.GetWorkflow(ctx, ref.WorkflowID, executionID).Get(ctx, nil); !errors.As(err, &canceled) {
		t.Fatalf("paused workflow was not canceled without business success: %v", err)
	}
	if err := pool.QueryRow(ctx, "SELECT status FROM runs WHERE run_id=$1::uuid", ref.RunID).Scan(&status); err != nil || status != "CANCELLED" {
		t.Fatalf("pre-effect Workflow cancellation did not reconcile Runtime lifecycle: %s %v", status, err)
	}
	t.Logf("SIGKILL recovered Run %s, Attempt %s, Turn %s, phase %s", ref.RunID, result.AttemptID, result.TurnID, result.Phase)
	return result
}
