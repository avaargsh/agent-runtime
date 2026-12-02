package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/startdispatch"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/worker"
	"go.temporal.io/sdk/workflow"
)

func externalIssuePool(t *testing.T, ctx context.Context) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("RUNTIME_ISSUE_DATABASE_URL")
	u, err := url.Parse(dsn)
	if err != nil || u.Scheme != "postgres" || u.Hostname() != "127.0.0.1" || u.Port() == "" ||
		u.Path != "/runtime72_disposable" || u.RawQuery != "sslmode=disable" || u.Fragment != "" {
		t.Fatal("expected a dedicated disposable loopback Runtime database")
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestExternalIssueAdmissionTemporalRecovery(t *testing.T) {
	if os.Getenv("RUNTIME_EXTERNAL_ISSUE_TEST") != "1" {
		t.Skip("opt-in only; consumes an ACP-admitted Run in a disposable database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	pool := externalIssuePool(t, ctx)
	store := postgres.New(pool)
	tenant, intent, digest, runID := os.Getenv("RUNTIME_ISSUE_TENANT"), os.Getenv("RUNTIME_ISSUE_INTENT"), os.Getenv("RUNTIME_ISSUE_DIGEST"), os.Getenv("RUNTIME_ISSUE_RUN")
	receipt, err := store.LookupIntent(ctx, tenant, intent, digest)
	if err != nil || receipt.RunID == "" || receipt.RunID != runID || receipt.WorkflowID != run.ACPWorkflowPrefix+runID {
		t.Fatal("ACP receipt does not bind the Runtime Run")
	}
	principal, err := store.GetRunPrincipalSnapshot(ctx, tenant, runID)
	if err != nil || principal.Validate() != nil {
		t.Fatal("missing immutable principal")
	}
	var raw []byte
	var runs, pending, preAttempts int
	err = pool.QueryRow(ctx, `SELECT input,
		(SELECT count(*) FROM runs),
		(SELECT count(*) FROM runtime_outbox WHERE event_type='RUN_START_REQUESTED' AND delivered_at IS NULL),
		(SELECT count(*) FROM runtime_run_attempts)
		FROM runs WHERE run_id=$1::uuid AND tenant_id=$2`, runID, tenant).Scan(&raw, &runs, &pending, &preAttempts)
	if err != nil || runs != 1 || pending != 1 || preAttempts != 0 {
		t.Fatalf("expected one fresh external Run/start request: %d/%d/%d (%v)", runs, pending, preAttempts, err)
	}
	_, inputDigest, err := run.DecodeDisposableIssueInput(raw)
	if err != nil {
		t.Fatalf("persisted Coding Issue input refused: %v", err)
	}
	binary := os.Getenv("RUNTIME_ISSUE_TEMPORAL_CLI")
	if !filepath.IsAbs(binary) {
		t.Fatal("set the verified Temporal CLI absolute path")
	}
	options := testsuite.DevServerOptions{
		ExistingPath: binary, DBFilename: filepath.Join(t.TempDir(), "history.db"), LogLevel: "error",
	}
	server, err := testsuite.StartDevServer(ctx, options)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if server != nil {
			_ = server.Stop()
		}
	}()
	c := server.Client()
	lost := &lostStartACK{Client: c}
	first, err := startdispatch.DispatchOnce(ctx, store, lost, "issue-first", time.Minute, time.Millisecond)
	if !errors.Is(err, startdispatch.ErrUnverifiedStart) || first.Delivered || first.RunID != runID || lost.calls != 1 {
		t.Fatalf("outbox did not retain uncertainty after committed Temporal start: %+v %v", first, err)
	}
	desc, err := c.DescribeWorkflowExecution(ctx, receipt.WorkflowID, "")
	if err != nil {
		t.Fatal(err)
	}
	execution := desc.GetWorkflowExecutionInfo().GetExecution().GetRunId()
	if execution == "" {
		t.Fatal("missing server-assigned execution identity")
	}
	c.Close()
	if err := server.Stop(); err != nil {
		t.Fatal(err)
	}
	server, err = testsuite.StartDevServer(ctx, options)
	if err != nil {
		t.Fatal(err)
	}
	c = server.Client()
	lost.Client = c
	second, err := startdispatch.DispatchOnce(ctx, postgres.New(pool), lost, "issue-recovery", time.Minute, time.Millisecond)
	if err != nil || !second.Delivered || second.RunID != runID || second.ExecutionID != execution || lost.calls != 1 {
		t.Fatalf("outbox retry did not find original Temporal execution: %+v %v", second, err)
	}

	marker := filepath.Join(t.TempDir(), "committed-turn")
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestExternalIssueProbeWorkerChild$")
	child.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"RUNTIME_ISSUE_PROBE_CHILD=1",
		"RUNTIME_ISSUE_DATABASE_URL=" + os.Getenv("RUNTIME_ISSUE_DATABASE_URL"),
		"RUNTIME_ISSUE_PROBE_TEMPORAL=" + server.FrontendHostPort(),
		"RUNTIME_ISSUE_PROBE_MARKER=" + marker,
	}
	child.Stdout, child.Stderr = os.Stdout, os.Stderr
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- child.Wait() }()
	t.Cleanup(func() { _ = child.Process.Kill() })
	var committed startdispatch.ProbeResult
	deadline := time.After(25 * time.Second)
	tick := time.NewTicker(40 * time.Millisecond)
	defer tick.Stop()
wait:
	for {
		select {
		case err := <-done:
			t.Fatalf("first Worker exited before its durable write: %v", err)
		case <-deadline:
			t.Fatal("first Worker did not reach committed identity")
		case <-tick.C:
			buf, err := os.ReadFile(marker)
			if err == nil && json.Unmarshal(buf, &committed) == nil {
				break wait
			}
		}
	}
	if committed.RunID != runID || committed.ExecutionID != execution || committed.AttemptID == "" || committed.TurnID == "" {
		t.Fatalf("invalid first Worker binding: %+v", committed)
	}
	var bound bool
	err = pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM runtime_run_attempts a
		JOIN runtime_decision_turns t USING (tenant_id, run_id, run_attempt_id)
		JOIN runtime_coding_checkpoints cp ON cp.tenant_id=a.tenant_id AND cp.run_id=a.run_id
		  AND cp.execution_id=a.temporal_execution_id AND cp.attempt_id=a.run_attempt_id
		  AND cp.turn_id=t.turn_id AND cp.input_digest=$6
		WHERE a.tenant_id=$1 AND a.run_id=$2::uuid AND a.temporal_execution_id=$3::uuid
		AND a.run_attempt_id=$4::uuid AND t.turn_id=$5::uuid AND t.turn_index=1
	)`, tenant, runID, execution, committed.AttemptID, committed.TurnID, inputDigest).Scan(&bound)
	if err != nil || !bound {
		t.Fatalf("first Worker identity not independently visible before SIGKILL: %v", err)
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	err = <-done
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("Worker did not report SIGKILL: %v", err)
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("Worker stopped for a reason other than SIGKILL: %v", err)
	}

	w := worker.New(c, startdispatch.DevelopmentQueue, worker.Options{})
	w.RegisterWorkflowWithOptions(startdispatch.AdmissionProbe, workflow.RegisterOptions{Name: startdispatch.DevelopmentWorkflow})
	w.RegisterActivityWithOptions(func(ctx context.Context, input startdispatch.ProbeInput) (startdispatch.ProbeResult, error) {
		return prepareCheckpointProbe(ctx, store, input)
	}, activity.RegisterOptions{Name: "BindAdmissionProbe"})
	if err := w.Start(); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	var recovered startdispatch.ProbeResult
	if err := c.GetWorkflow(ctx, receipt.WorkflowID, execution).Get(ctx, &recovered); err != nil || recovered != committed {
		t.Fatalf("Worker restart did not reuse original identity: %+v (%v)", recovered, err)
	}
	var starts, delivered, attempts, turns, decisionCheckpoints, codingCheckpoints int
	var runStatus string
	err = pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM runs),
		(SELECT count(*) FROM runtime_outbox WHERE event_type='RUN_START_REQUESTED'),
		(SELECT count(delivered_at) FROM runtime_outbox WHERE event_type='RUN_START_REQUESTED'),
		(SELECT count(*) FROM runtime_run_attempts),
		(SELECT count(*) FROM runtime_decision_turns),
		(SELECT count(*) FROM runtime_decision_checkpoints),
		(SELECT count(*) FROM runtime_coding_checkpoints),
		(SELECT status FROM runs WHERE run_id=$1::uuid)`, runID).
		Scan(&runs, &starts, &delivered, &attempts, &turns, &decisionCheckpoints, &codingCheckpoints, &runStatus)
	if err != nil || runs != 1 || starts != 1 || delivered != 1 || attempts != 1 || turns != 1 ||
		decisionCheckpoints != 0 || codingCheckpoints != 1 || runStatus != string(run.StatusQueued) {
		t.Fatalf("checkpoint probe duplicated or advanced business state: %d/%d/%d/%d/%d/%d/%d/%s (%v)", runs, starts, delivered, attempts, turns, decisionCheckpoints, codingCheckpoints, runStatus, err)
	}
	var recoveredRaw []byte
	err = pool.QueryRow(ctx, "SELECT input FROM runs WHERE run_id=$1::uuid AND tenant_id=$2", runID, tenant).Scan(&recoveredRaw)
	if err != nil {
		t.Fatal(err)
	}
	_, recoveredDigest, err := run.DecodeDisposableIssueInput(recoveredRaw)
	if err != nil || recoveredDigest != inputDigest {
		t.Fatal("typed Coding Issue input changed across Worker recovery")
	}
	ref := run.AcceptedCodingRef{TenantID: tenant, RunID: runID, WorkflowID: receipt.WorkflowID, RunIntentID: intent, RequestDigest: digest}
	wrong := ref
	wrong.TenantID += "-other"
	if _, err := store.PrepareDisposableCoding(ctx, wrong, execution); !errors.Is(err, run.ErrDisposableIssueInput) {
		t.Fatalf("cross-tenant checkpoint attempt was not denied: %v", err)
	}
	if _, err := store.PrepareDisposableCoding(ctx, ref, "00000000-0000-4000-8000-000000000001"); !errors.Is(err, postgres.ErrTemporalExecutionConflict) {
		t.Fatalf("different Temporal execution was not denied: %v", err)
	}
	if _, err := pool.Exec(ctx, "UPDATE runtime_coding_checkpoints SET input_digest=input_digest WHERE run_id=$1::uuid", runID); err == nil {
		t.Fatal("checkpoint permits mutation")
	}
	if _, err := pool.Exec(ctx, "TRUNCATE runtime_coding_checkpoints"); err == nil {
		t.Fatal("checkpoint permits truncation")
	}
	t.Logf("Same external Run %s, Temporal execution %s, Attempt %s, Turn %s after Worker SIGKILL; one immutable Coding checkpoint and business Run remains QUEUED", runID, execution, recovered.AttemptID, recovered.TurnID)
}

func TestExternalIssueProbeWorkerChild(t *testing.T) {
	if os.Getenv("RUNTIME_ISSUE_PROBE_CHILD") != "1" {
		t.Skip("subprocess only")
	}
	addr, marker := os.Getenv("RUNTIME_ISSUE_PROBE_TEMPORAL"), os.Getenv("RUNTIME_ISSUE_PROBE_MARKER")
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" || !filepath.IsAbs(marker) {
		t.Fatal("only the isolated local Temporal test can start this Worker")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	pool := externalIssuePool(t, ctx)
	c, err := client.Dial(client.Options{HostPort: addr})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	w := worker.New(c, startdispatch.DevelopmentQueue, worker.Options{})
	w.RegisterWorkflowWithOptions(startdispatch.AdmissionProbe, workflow.RegisterOptions{Name: startdispatch.DevelopmentWorkflow})
	store := postgres.New(pool)
	w.RegisterActivityWithOptions(func(ctx context.Context, input startdispatch.ProbeInput) (startdispatch.ProbeResult, error) {
		result, err := prepareCheckpointProbe(ctx, store, input)
		if err != nil {
			return result, err
		}
		buf, err := json.Marshal(result)
		if err != nil {
			return result, err
		}
		if err := os.WriteFile(marker, buf, 0600); err != nil {
			return result, err
		}
		<-ctx.Done()
		return result, ctx.Err()
	}, activity.RegisterOptions{Name: "BindAdmissionProbe"})
	if err := w.Start(); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	<-ctx.Done()
	t.Fatal("first Worker was not killed")
}

// No business workflow is registered; the test wrapper only persists
// its typed checkpoint before acknowledging the existing probe activity.
func prepareCheckpointProbe(ctx context.Context, store *postgres.Store, input startdispatch.ProbeInput) (startdispatch.ProbeResult, error) {
	info := activity.GetInfo(ctx)
	if info.WorkflowType == nil || info.WorkflowType.Name != startdispatch.DevelopmentWorkflow ||
		info.WorkflowExecution.ID != input.WorkflowID {
		return startdispatch.ProbeResult{}, startdispatch.ErrExecutionConflict
	}
	got, err := store.PrepareDisposableCoding(ctx, run.AcceptedCodingRef{
		TenantID: input.TenantID, RunID: input.RunID, WorkflowID: input.WorkflowID,
		RunIntentID: input.RunIntentID, RequestDigest: input.RequestDigest,
	}, info.WorkflowExecution.RunID)
	if err != nil {
		return startdispatch.ProbeResult{}, err
	}
	return startdispatch.ProbeResult{RunID: got.RunID, ExecutionID: got.ExecutionID, AttemptID: got.AttemptID, TurnID: got.TurnID}, nil
}
