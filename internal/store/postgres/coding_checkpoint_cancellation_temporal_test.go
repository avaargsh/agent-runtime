package postgres_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/startdispatch"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/google/uuid"
	commonpb "go.temporal.io/api/common/v1"
	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/api/serviceerror"
	"go.temporal.io/api/workflowservice/v1"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/worker"
	"go.temporal.io/sdk/workflow"
)

// Pause the first dispatch after PostgreSQL grants its lease but before Temporal sees the request.
type heldCodingStart struct {
	lostStartACK
	entered chan struct{}
	release chan struct{}
}

func (h *heldCodingStart) ExecuteWorkflow(ctx context.Context, options client.StartWorkflowOptions, wf interface{}, args ...interface{}) (client.WorkflowRun, error) {
	select {
	case h.entered <- struct{}{}:
	default:
	}
	select {
	case <-h.release:
		return h.lostStartACK.ExecuteWorkflow(ctx, options, wf, args...)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestCodingCheckpointSurvivesTemporalAdmissionProbeCancellation(t *testing.T) {
	if os.Getenv("RUNTIME_TEMPORAL_INTEGRATION") != "1" {
		t.Skip("requires real Temporal CLI dev server and PostgreSQL")
	}
	t.Run("recorded_request", func(t *testing.T) { runCodingCancellationFixture(t, false) })
	t.Run("unrelated_request", func(t *testing.T) { runCodingCancellationFixture(t, true) })
}

func runCodingCancellationFixture(t *testing.T, unrelated bool) {
	t.Helper()
	pool, store := newTestStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	cmd := testIntent()
	cmd.Input = []byte(disposableCodingIssueFixture)
	receipt, err := store.AcceptIntentWithPrincipal(ctx, cmd, trustedSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	_, digest, err := run.DecodeDisposableIssueInput(cmd.Input)
	if err != nil {
		t.Fatal(err)
	}
	server, err := testsuite.StartDevServer(ctx, testsuite.DevServerOptions{
		CachedDownload: testsuite.CachedDownload{Version: "v1.10.0"},
		ExistingPath:   os.Getenv("RUNTIME_ISSUE_TEMPORAL_CLI"),
		DBFilename:     filepath.Join(t.TempDir(), "history.db"),
		LogLevel:       "error",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := server.Stop(); err != nil {
			t.Errorf("stop Temporal test server: %v", err)
		}
	}()
	c := server.Client()
	defer c.Close()

	committed := make(chan startdispatch.ProbeResult, 1)
	stopped := make(chan error, 1)
	var calls atomic.Int32
	w := worker.New(c, startdispatch.DevelopmentQueue, worker.Options{
		DefaultHeartbeatThrottleInterval: 50 * time.Millisecond,
	})
	w.RegisterWorkflowWithOptions(startdispatch.AdmissionProbe, workflow.RegisterOptions{Name: startdispatch.DevelopmentWorkflow})
	w.RegisterActivityWithOptions(func(ctx context.Context, input startdispatch.ProbeInput) (startdispatch.ProbeResult, error) {
		if calls.Add(1) != 1 {
			return startdispatch.ProbeResult{}, errors.New("unexpected second probe activity")
		}
		result, err := prepareCheckpointProbe(ctx, store, input)
		if err != nil {
			return result, err
		}
		committed <- result
		// Test-only heartbeat and pause: distinguish the Worker observing cancellation
		// from the Temporal workflow reaching a terminal status.
		tick := time.NewTicker(50 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				stopped <- ctx.Err()
				return result, ctx.Err()
			case <-tick.C:
				activity.RecordHeartbeat(ctx)
			}
		}
	}, activity.RegisterOptions{Name: "BindAdmissionProbe"})
	if err := w.Start(); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()

	stepCtx, stop := context.WithTimeout(ctx, 8*time.Second)
	defer stop()
	codingRef := run.AcceptedCodingRef{
		TenantID: receipt.TenantID, RunID: receipt.RunID, WorkflowID: receipt.WorkflowID,
		RunIntentID: receipt.RunIntentID, RequestDigest: receipt.RequestDigest,
	}
	requestID := uuid.NewString()
	start := &heldCodingStart{
		lostStartACK: lostStartACK{Client: c},
		entered:      make(chan struct{}, 1),
		release:      make(chan struct{}),
	}
	type dispatchOutcome struct {
		result startdispatch.Result
		err    error
	}
	finished := make(chan dispatchOutcome, 1)
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		result, err := startdispatch.DispatchOnce(stepCtx, store, start, "coding-cancel-probe", time.Minute, time.Millisecond)
		finished <- dispatchOutcome{result, err}
	}()
	defer func() { stop(); <-exited }()
	select {
	case <-start.entered:
	case early := <-finished:
		t.Fatalf("first dispatcher exited before acquiring the lease: %+v", early)
	case <-stepCtx.Done():
		t.Fatal("first dispatcher did not reach the network boundary")
	}

	var absent *serviceerror.NotFound
	if _, err := c.DescribeWorkflowExecution(stepCtx, receipt.WorkflowID, ""); !errors.As(err, &absent) {
		t.Fatalf("paused first start must be absent at Temporal: %v", err)
	}
	if _, err := store.RecordCodingCancelRequest(stepCtx, codingRef, uuid.NewString(), requestID); !errors.Is(err, postgres.ErrCodingCancelRequestDenied) {
		t.Fatalf("unbound cancellation was recorded: %v", err)
	}
	pendingRequest, err := store.RecordPendingCodingCancelRequest(stepCtx, codingRef, requestID)
	if err != nil || pendingRequest.RequestID != requestID || pendingRequest.ExecutionID != "" || pendingRequest.RecordedAt.IsZero() {
		t.Fatalf("pre-bind request did not remain unbound: %+v (%v)", pendingRequest, err)
	}
	reopenedBeforeBind := postgres.New(pool)
	gotPending, err := reopenedBeforeBind.RecordPendingCodingCancelRequest(stepCtx, codingRef, requestID)
	if err != nil || gotPending != pendingRequest {
		t.Fatalf("pre-bind replay changed the request: %+v (%v)", gotPending, err)
	}
	if _, err := reopenedBeforeBind.RecordPendingCodingCancelRequest(stepCtx, codingRef, uuid.NewString()); !errors.Is(err, postgres.ErrCodingCancelRequestDenied) {
		t.Fatalf("changed pre-bind request ID was not denied: %v", err)
	}
	busy, err := startdispatch.DispatchOnce(stepCtx, store, c, "coding-cancel-contender", time.Minute, time.Millisecond)
	if err != nil || busy.Found || busy.Delivered {
		t.Fatalf("temporary absence must not permit a second leased start: %+v (%v)", busy, err)
	}
	var state string
	var pending, requests int
	err = pool.QueryRow(stepCtx, `SELECT status,
		(SELECT count(*) FROM runtime_outbox WHERE aggregate_id=$1::uuid AND delivered_at IS NULL),
		(SELECT count(*) FROM runtime_coding_cancel_requests)
		FROM runs WHERE run_id=$1::uuid`, receipt.RunID).Scan(&state, &pending, &requests)
	if err != nil || state != string(run.StatusQueued) || pending != 1 || requests != 1 {
		t.Fatalf("absence changed business state or discarded the start: %s/%d/%d (%v)", state, pending, requests, err)
	}

	close(start.release)
	var first dispatchOutcome
	select {
	case first = <-finished:
	case <-stepCtx.Done():
		t.Fatal("original dispatcher did not finish")
	}
	if !errors.Is(first.err, startdispatch.ErrUnverifiedStart) || first.result.Delivered || first.result.RunID != receipt.RunID || start.calls != 1 {
		t.Fatalf("lost ACK did not preserve the original start: %+v (%v), calls=%d", first.result, first.err, start.calls)
	}
	description, err := c.DescribeWorkflowExecution(stepCtx, receipt.WorkflowID, "")
	if err != nil || description.GetWorkflowExecutionInfo().GetExecution().GetRunId() == "" {
		t.Fatalf("original start did not become visible: %v", err)
	}
	exactExecution := description.GetWorkflowExecutionInfo().GetExecution().GetRunId()
	var before startdispatch.ProbeResult
	select {
	case before = <-committed:
	case <-stepCtx.Done():
		t.Fatal("probe did not commit its checkpoint")
	}
	if before.RunID != receipt.RunID || before.ExecutionID != exactExecution || before.AttemptID == "" || before.TurnID == "" {
		t.Fatalf("unexpected checkpoint identity: %+v", before)
	}

	if _, err := store.InspectCodingCancelRequest(stepCtx, codingRef, exactExecution); !errors.Is(err, postgres.ErrCodingCancelRequestDenied) {
		t.Fatalf("checkpoint alone must not expose a bound request before the start is verified: %v", err)
	}
	var dispatch startdispatch.Result
	for {
		dispatch, err = startdispatch.DispatchOnce(stepCtx, store, start, "coding-cancel-reconcile", time.Minute, time.Millisecond)
		if err != nil || dispatch.Found {
			break
		}
		select {
		case <-stepCtx.Done():
			t.Fatal("original start was not reclaimable for reconciliation")
		case <-time.After(time.Millisecond):
		}
	}
	if err != nil || !dispatch.Delivered || dispatch.RunID != receipt.RunID || dispatch.ExecutionID != exactExecution || start.calls != 1 {
		t.Fatalf("reconciliation did not recover the same start: %+v (%v), calls=%d", dispatch, err, start.calls)
	}
	assertPersisted := func() {
		t.Helper()
		var bound, oneDeliveredStart bool
		var runs, attempts, turns, coding, sre, operations int
		var status string
		err := pool.QueryRow(stepCtx, `SELECT EXISTS (
			SELECT 1 FROM runtime_coding_checkpoints
			WHERE tenant_id=$1 AND run_id=$2::uuid AND execution_id=$3::uuid
			  AND attempt_id=$4::uuid AND turn_id=$5::uuid AND input_digest=$6
		), (SELECT count(*) FROM runs),
		(SELECT count(*)=1 AND count(delivered_at)=1 FROM runtime_outbox WHERE event_type='RUN_START_REQUESTED'),
		(SELECT count(*) FROM runtime_run_attempts),
		(SELECT count(*) FROM runtime_decision_turns),
		(SELECT count(*) FROM runtime_coding_checkpoints),
		(SELECT count(*) FROM runtime_decision_checkpoints),
		(SELECT count(*) FROM runtime_execution_outbox),
		(SELECT status FROM runs WHERE run_id=$2::uuid)`,
			receipt.TenantID, receipt.RunID, before.ExecutionID, before.AttemptID, before.TurnID, digest).
			Scan(&bound, &runs, &oneDeliveredStart, &attempts, &turns, &coding, &sre, &operations, &status)
		if err != nil || !bound || runs != 1 || !oneDeliveredStart || attempts != 1 || turns != 1 ||
			coding != 1 || sre != 0 || operations != 0 || status != string(run.StatusQueued) {
			t.Fatalf("unexpected durable state: bound=%t one_delivered_start=%t run/attempt/turn/coding/sre/effect=%d/%d/%d/%d/%d/%d status=%s (%v)",
				bound, oneDeliveredStart, runs, attempts, turns, coding, sre, operations, status, err)
		}
	}
	assertPersisted()

	saved, err := store.InspectCodingCancelRequest(stepCtx, codingRef, dispatch.ExecutionID)
	if err != nil || saved.RequestID != pendingRequest.RequestID || saved.RecordedAt != pendingRequest.RecordedAt ||
		saved.ExecutionID != exactExecution {
		t.Fatalf("original pending request did not bind to the verified execution: %+v (%v)", saved, err)
	}
	// Reopen the repository after discarding the original write receipt.
	reopened := postgres.New(pool)
	got, err := reopened.InspectCodingCancelRequest(stepCtx, codingRef, dispatch.ExecutionID)
	if err != nil || got != saved {
		t.Fatalf("reopened repository did not find the same request: %+v (%v)", got, err)
	}
	replay, err := reopened.RecordCodingCancelRequest(stepCtx, codingRef, dispatch.ExecutionID, requestID)
	if err != nil || replay != saved {
		t.Fatalf("same ID changed the recorded request: %+v (%v)", replay, err)
	}
	crossTenant := codingRef
	crossTenant.TenantID += "-other"
	for _, rejected := range []struct {
		ref                    run.AcceptedCodingRef
		executionID, requestID string
	}{
		{codingRef, dispatch.ExecutionID, uuid.NewString()},
		{codingRef, uuid.NewString(), requestID},
		{crossTenant, dispatch.ExecutionID, requestID},
	} {
		if _, err := reopened.RecordCodingCancelRequest(stepCtx, rejected.ref, rejected.executionID, rejected.requestID); !errors.Is(err, postgres.ErrCodingCancelRequestDenied) {
			t.Fatalf("conflicting request accepted: %v", err)
		}
	}
	if _, err := pool.Exec(stepCtx, "UPDATE runtime_coding_cancel_requests SET request_id=request_id"); err == nil {
		t.Fatal("recorded request is mutable")
	}
	// A recorded request and a live execution are not terminal evidence.
	live, err := c.DescribeWorkflowExecution(stepCtx, receipt.WorkflowID, dispatch.ExecutionID)
	if err != nil || live.GetWorkflowExecutionInfo().GetStatus() != enumspb.WORKFLOW_EXECUTION_STATUS_RUNNING ||
		live.GetWorkflowExecutionInfo().GetExecution().GetWorkflowId() != receipt.WorkflowID ||
		live.GetWorkflowExecutionInfo().GetExecution().GetRunId() != dispatch.ExecutionID {
		t.Fatalf("expected the exact execution still RUNNING before cancellation: %v (%v)", live, err)
	}
	wrongExecution := uuid.NewString()
	var wrongExecutionAbsent *serviceerror.NotFound
	if _, err := c.DescribeWorkflowExecution(stepCtx, receipt.WorkflowID, wrongExecution); !errors.As(err, &wrongExecutionAbsent) {
		t.Fatalf("wrong execution must not resolve to the live workflow: %v", err)
	}
	assertPersisted()
	if fact, err := startdispatch.ReadDisposableCodingCancellation(stepCtx, reopened, c, codingRef, dispatch.ExecutionID, requestID); !errors.Is(err, startdispatch.ErrUnverifiedCodingCancellation) || fact.RecordedRequest.RequestID != "" || fact.CancelRequestedEventID != 0 || fact.CanceledEventID != 0 {
		t.Fatalf("running execution must not expose cancellation evidence: %+v (%v)", fact, err)
	}

	// Submit the cancellation through a disposable client. The test transport
	// boundary discards the successful ACK by tearing down the sender; the
	// observer starts with only the original execution/request identity.
	options := client.Options{HostPort: server.FrontendHostPort(), Namespace: client.DefaultNamespace}
	sender, err := client.DialContext(stepCtx, options)
	if err != nil {
		t.Fatal(err)
	}
	request := &workflowservice.RequestCancelWorkflowExecutionRequest{
		Namespace: options.Namespace,
		WorkflowExecution: &commonpb.WorkflowExecution{
			WorkflowId: receipt.WorkflowID, RunId: dispatch.ExecutionID,
		},
		RequestId: got.RequestID,
		Identity:  "coding-cancel-ack-probe",
	}
	if unrelated {
		// The recorded command is never submitted in this case. A separate
		// request closes the same disposable execution.
		request.RequestId = uuid.NewString()
		request.Identity = "unrelated-cancel-fixture"
		if request.RequestId == got.RequestID {
			t.Fatal("negative control requires a distinct cancellation request")
		}
	}
	_, submitErr := sender.WorkflowService().RequestCancelWorkflowExecution(stepCtx, request)
	sender.Close()
	if submitErr != nil {
		t.Fatalf("could not seed a committed cancel request: %v", submitErr)
	}
	observer, err := client.DialContext(stepCtx, options)
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close()
	var result startdispatch.ProbeResult
	if err := observer.GetWorkflow(stepCtx, receipt.WorkflowID, dispatch.ExecutionID).Get(stepCtx, &result); !temporal.IsCanceledError(err) {
		t.Fatalf("expected Temporal cancellation, not probe success: %+v (%v)", result, err)
	}
	described, err := observer.DescribeWorkflowExecution(stepCtx, receipt.WorkflowID, dispatch.ExecutionID)
	if err != nil || described.GetWorkflowExecutionInfo().GetStatus() != enumspb.WORKFLOW_EXECUTION_STATUS_CANCELED ||
		described.GetWorkflowExecutionInfo().GetExecution().GetWorkflowId() != receipt.WorkflowID ||
		described.GetWorkflowExecutionInfo().GetExecution().GetRunId() != dispatch.ExecutionID {
		t.Fatalf("exact Temporal execution did not close CANCELED: %v (%v)", described, err)
	}
	// A closed workflow must not make a different execution appear canceled.
	wrongExecutionAbsent = nil
	if _, err := observer.DescribeWorkflowExecution(stepCtx, receipt.WorkflowID, wrongExecution); !errors.As(err, &wrongExecutionAbsent) {
		t.Fatalf("wrong execution must remain absent after cancellation: %v", err)
	}
	assertPersisted()
	select {
	case err := <-stopped:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Worker did not observe cancellation: %v", err)
		}
	case <-stepCtx.Done():
		t.Fatal("Temporal closed the workflow without observed Worker cancellation")
	}
	// Replay the same command only against the already observed terminal
	// execution. A closed execution may be reported as NotFound by this RPC;
	// that error is never used as proof of cancellation.
	if !unrelated {
		_, err = observer.WorkflowService().RequestCancelWorkflowExecution(stepCtx, request)
		var closed *serviceerror.NotFound
		if err != nil && !errors.As(err, &closed) {
			t.Fatalf("unexpected response replaying the same cancellation request: %v", err)
		}
	}
	history := observer.GetWorkflowHistory(stepCtx, receipt.WorkflowID, dispatch.ExecutionID, false, enumspb.HISTORY_EVENT_FILTER_TYPE_ALL_EVENT)
	var requested, canceled int
	for history.HasNext() {
		event, err := history.Next()
		if err != nil {
			t.Fatal(err)
		}
		switch event.GetEventType() {
		case enumspb.EVENT_TYPE_WORKFLOW_EXECUTION_CANCEL_REQUESTED:
			requested++
		case enumspb.EVENT_TYPE_WORKFLOW_EXECUTION_CANCELED:
			canceled++
		}
	}
	if requested != 1 || canceled != 1 {
		t.Fatalf("expected one cancellation request and one terminal event, got %d/%d", requested, canceled)
	}

	fact, err := startdispatch.ReadDisposableCodingCancellation(stepCtx, reopened, observer, codingRef, dispatch.ExecutionID, requestID)
	if err != nil || fact.RecordedRequest != saved || fact.CancelRequestedEventID <= 0 ||
		fact.CanceledEventID <= fact.CancelRequestedEventID {
		t.Fatalf("exact cancellation observation: %+v (%v)", fact, err)
	}
	// Re-read from the repository and Temporal; do not reuse the earlier result.
	againFact, err := startdispatch.ReadDisposableCodingCancellation(stepCtx, postgres.New(pool), observer, codingRef, dispatch.ExecutionID, requestID)
	if err != nil || againFact != fact {
		t.Fatalf("replayed cancellation observation changed: %+v (%v)", againFact, err)
	}
	for _, rejected := range []struct {
		ref                    run.AcceptedCodingRef
		executionID, requestID string
	}{
		{codingRef, wrongExecution, requestID},
		{codingRef, dispatch.ExecutionID, uuid.NewString()},
		{crossTenant, dispatch.ExecutionID, requestID},
	} {
		deniedFact, err := startdispatch.ReadDisposableCodingCancellation(stepCtx, reopened, observer, rejected.ref, rejected.executionID, rejected.requestID)
		if !errors.Is(err, startdispatch.ErrUnverifiedCodingCancellation) || deniedFact != (startdispatch.CodingCancellationObservation{}) {
			t.Fatalf("mismatched cancellation observation accepted: %+v (%v)", deniedFact, err)
		}
	}
	assertPersisted()

	// The SRE pre-Decision cancel command must not accept a Coding checkpoint,
	// even for a correctly bound, already canceled probe execution.
	decisionRef := run.AcceptedDecisionRef{
		TenantID: receipt.TenantID, RunID: receipt.RunID, WorkflowID: receipt.WorkflowID,
		RunIntentID: receipt.RunIntentID, RequestDigest: receipt.RequestDigest,
	}
	if err := decisionRef.Validate(); err != nil {
		t.Fatalf("bad test binding: %v", err)
	}
	if err := store.CancelPreparedDecision(stepCtx, decisionRef, dispatch.ExecutionID); !errors.Is(err, run.ErrDecisionPreparationDenied) {
		t.Fatalf("SRE cancellation path must reject Coding checkpoints: %v", err)
	}
	accepted, err := store.LookupIntent(stepCtx, receipt.TenantID, receipt.RunIntentID, receipt.RequestDigest)
	if err != nil || accepted.RunID != receipt.RunID || accepted.WorkflowID != receipt.WorkflowID {
		t.Fatalf("startup acceptance mapping changed after cancellation: %+v (%v)", accepted, err)
	}
	assertPersisted()
	finalRequest, err := reopened.InspectCodingCancelRequest(stepCtx, codingRef, dispatch.ExecutionID)
	if err != nil || finalRequest != saved {
		t.Fatalf("Temporal cancellation changed the request record: %+v (%v)", finalRequest, err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected a single probe activity, got %d", got)
	}
	if unrelated {
		t.Log("Distinct unrecorded cancellation closed the same execution; correlation returned the recorded request, not causal authority; business Run remains QUEUED; no execution outbox entry")
	} else {
		t.Log("Temporal CANCELED after lost ACK and same-request replay; Worker observed cancellation; same Coding checkpoint and business Run still QUEUED; no execution outbox entry")
	}
}
