package postgres_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/startdispatch"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"
)

// Test-only transport: no production capability, permit, or business Run
// transition is issued. The fixed public Issue is the only supported source.
var issueMCPEnv = []string{
	"RUNTIME_ISSUE_MCP_URL", "RUNTIME_ISSUE_MCP_PYTHON", "RUNTIME_ISSUE_MCP_SCRIPT",
	"RUNTIME_ISSUE_MCP_AUTHORITY", "RUNTIME_ISSUE_MCP_CA", "RUNTIME_ISSUE_MCP_CERT", "RUNTIME_ISSUE_MCP_KEY",
}

type issueMCPFixture struct {
	endpoint, python, script, authority string
	client                              *http.Client
	crashMarker                         string
	crashBeforeReceipt                  bool
}

func exactFixtureRoute(raw, scheme, path string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() != "127.0.0.1" {
		return false
	}
	port, err := strconv.Atoi(u.Port())
	return err == nil && port >= 1 && port <= 65535 &&
		raw == fmt.Sprintf("%s://127.0.0.1:%d%s", scheme, port, path)
}

func loadIssueMCPFixture() (*issueMCPFixture, error) {
	endpoint := os.Getenv(issueMCPEnv[0])
	any := false
	for _, name := range issueMCPEnv {
		any = any || os.Getenv(name) != ""
	}
	if !any {
		if os.Getenv("RUNTIME_ISSUE_MCP_CRASH_MARKER") != "" || os.Getenv("RUNTIME_ISSUE_MCP_CRASH_BEFORE_RECEIPT") != "" {
			return nil, errors.New("MCP crash point requires a configured tool fixture")
		}
		return nil, nil
	}
	f := &issueMCPFixture{endpoint: endpoint, python: os.Getenv(issueMCPEnv[1]), script: os.Getenv(issueMCPEnv[2]), authority: os.Getenv(issueMCPEnv[3]), crashMarker: os.Getenv("RUNTIME_ISSUE_MCP_CRASH_MARKER")}
	if f.crashMarker != "" && (!filepath.IsAbs(f.crashMarker) || os.Getenv("RUNTIME_MODEL_WORKER_CHILD") != "1") {
		return nil, errors.New("invalid MCP crash marker")
	}
	switch os.Getenv("RUNTIME_ISSUE_MCP_CRASH_BEFORE_RECEIPT") {
	case "":
	case "true":
		if f.crashMarker == "" || os.Getenv("RUNTIME_MODEL_LOCAL_TOOL_CHILD") != "1" {
			return nil, errors.New("before-receipt crash point is local synthetic only")
		}
		f.crashBeforeReceipt = true
	default:
		return nil, errors.New("invalid MCP crash point")
	}
	if !exactFixtureRoute(f.endpoint, "http", "/mcp") || !exactFixtureRoute(f.authority, "https", "") {
		return nil, errors.New("MCP fixture requires exact loopback routes")
	}
	for _, name := range []string{issueMCPEnv[1], issueMCPEnv[2], issueMCPEnv[4], issueMCPEnv[5], issueMCPEnv[6]} {
		p := os.Getenv(name)
		info, err := os.Stat(p)
		if !filepath.IsAbs(p) || err != nil || !info.Mode().IsRegular() {
			return nil, errors.New("MCP fixture requires absolute local assets")
		}
	}
	ca, err := os.ReadFile(os.Getenv(issueMCPEnv[4]))
	if err != nil || len(ca) > 65536 {
		return nil, errors.New("MCP fixture CA unavailable")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("MCP fixture invalid CA")
	}
	cert, err := tls.LoadX509KeyPair(os.Getenv(issueMCPEnv[5]), os.Getenv(issueMCPEnv[6]))
	if err != nil {
		return nil, errors.New("MCP fixture identity unavailable")
	}
	f.client = &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{cert},
			VerifyConnection: func(s tls.ConnectionState) error {
				if len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 || len(s.PeerCertificates[0].URIs) != 1 ||
					s.PeerCertificates[0].URIs[0].String() != "spiffe://example.org/acp-issue-tool" {
					return errors.New("unexpected MCP authority peer")
				}
				return nil
			}}}}
	return f, nil
}

type issueToolAuthority struct {
	Schema    string `json:"schema_version"`
	Tenant    string `json:"tenant_id"`
	Intent    string `json:"run_intent_id"`
	Run       string `json:"run_id"`
	Digest    string `json:"request_digest"`
	Project   string `json:"project_id"`
	Agent     string `json:"agent_id"`
	Release   string `json:"agent_release_id"`
	Session   string `json:"session_id"`
	Principal string `json:"principal_id"`
	Subject   string `json:"subject_id"`
	Actor     string `json:"actor_id"`
	Policy    string `json:"policy_revision"`
	Config    string `json:"config_digest"`
}

func (f *issueMCPFixture) current(ctx context.Context, input startdispatch.ProbeInput, id run.Identity, principal run.PrincipalSnapshot) bool {
	target := f.authority + "/internal/v1/run-authority/" + input.RunIntentID + "?" + url.Values{"run_id": {input.RunID}, "request_digest": {input.RequestDigest}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return false
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Content-Type") != "application/json" {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil || len(raw) > 4096 {
		return false
	}
	var got issueToolAuthority
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&got) != nil || d.Decode(new(any)) != io.EOF || got.Principal == "" {
		return false
	}
	expected := issueToolAuthority{Schema: "acp.run-authority.v1", Tenant: input.TenantID, Intent: input.RunIntentID, Run: input.RunID, Digest: input.RequestDigest,
		Project: principal.ProjectID, Agent: id.AgentID, Release: id.AgentReleaseID, Session: id.SessionID, Principal: got.Principal,
		Subject: principal.SubjectID, Actor: principal.ActorID, Policy: principal.PolicyRevision, Config: principal.ConfigDigest}
	return got == expected && ctx.Err() == nil
}

type issueToolReceipt struct {
	RunID           string
	AttemptID       string
	TurnID          string
	IssueDigest     string
	ToolExecutionID string
}

type issueToolWorkflowResult struct {
	startdispatch.ProbeResult
	Tool *issueToolReceipt
}

// Temporal may retry Activity ACK loss after the model checkpoint, but
// the durable tool reservation fences provider calls. A missing receipt
// after reservation is UNKNOWN and terminates the test workflow without reissue.
func issueModelAndToolProbe(ctx workflow.Context, input startdispatch.ProbeInput) (issueToolWorkflowResult, error) {
	bound, err := startdispatch.AdmissionProbe(ctx, input)
	result := issueToolWorkflowResult{ProbeResult: bound}
	if err != nil {
		return result, err
	}
	ctx = workflow.WithActivityOptions(ctx, workflow.ActivityOptions{StartToCloseTimeout: 15 * time.Second,
		RetryPolicy: &temporal.RetryPolicy{MaximumAttempts: 3}})
	var tool issueToolReceipt
	if err := workflow.ExecuteActivity(ctx, "ReadDisposableIssueSnapshot", input, bound).Get(ctx, &tool); err != nil {
		return result, err
	}
	result.Tool = &tool
	return result, nil
}

func (f *issueMCPFixture) observe(ctx context.Context, pool *pgxpool.Pool, store *postgres.Store, input startdispatch.ProbeInput, bound startdispatch.ProbeResult) (issueToolReceipt, error) {
	fail := func(code string) (issueToolReceipt, error) {
		return issueToolReceipt{}, temporal.NewNonRetryableApplicationError("disposable read-only MCP observation not confirmed", code, nil)
	}
	info := activity.GetInfo(ctx)
	if info.WorkflowType == nil || info.WorkflowType.Name != startdispatch.DevelopmentWorkflow ||
		info.WorkflowExecution.ID != input.WorkflowID || info.WorkflowExecution.RunID != bound.ExecutionID || input.RunID != bound.RunID {
		return fail("MCP_BINDING")
	}
	cp, err := store.PrepareDisposableCoding(ctx, run.AcceptedCodingRef{TenantID: input.TenantID, RunID: input.RunID, WorkflowID: input.WorkflowID, RunIntentID: input.RunIntentID, RequestDigest: input.RequestDigest}, bound.ExecutionID)
	if err != nil || cp.AttemptID != bound.AttemptID || cp.TurnID != bound.TurnID {
		return fail("MCP_BINDING")
	}
	if _, err = store.ReadDisposableModelReceipt(ctx, cp); err != nil {
		return fail("MCP_MODEL_RECEIPT")
	}
	identity, err := store.GetRunIdentity(ctx, input.RunID)
	if err != nil || identity.Validate() != nil || identity.TenantID != input.TenantID || identity.RunID != input.RunID {
		return fail("MCP_BINDING")
	}
	principal, err := store.GetRunPrincipalSnapshot(ctx, input.TenantID, input.RunID)
	if err != nil || principal.Validate() != nil {
		return fail("MCP_BINDING")
	}
	var raw []byte
	if err = pool.QueryRow(ctx, `SELECT input FROM runs WHERE tenant_id=$1 AND run_id=$2::uuid AND run_intent_id=$3::uuid AND source_request_digest=$4 AND status='QUEUED'`, input.TenantID, input.RunID, input.RunIntentID, input.RequestDigest).Scan(&raw); err != nil {
		return fail("MCP_BINDING")
	}
	issue, digest, err := run.DecodeDisposableIssueInput(raw)
	if err != nil || digest != cp.InputDigest {
		return fail("MCP_BINDING")
	}
	if !f.current(ctx, input, identity, principal) {
		return fail("MCP_AUTHORITY_DENIED")
	}
	reservation, fresh, err := store.ReserveDisposableIssueObservation(ctx, cp)
	if err != nil || reservation.IssueDigest != issue.IssueSnapshotDigest {
		return fail("MCP_RESERVATION")
	}
	if !fresh {
		if reservation.State != postgres.IssueObservationRecorded {
			return fail("MCP_RECEIPT_UNKNOWN")
		}
		// Current authority was independently re-read before returning the
		// old receipt. It is not reused as an authority grant.
		return issueToolReceipt{RunID: bound.RunID, AttemptID: bound.AttemptID, TurnID: bound.TurnID,
			IssueDigest: reservation.IssueDigest, ToolExecutionID: reservation.ToolExecutionID}, nil
	}
	// MCP transport gets only fixed public source selectors, not credentials,
	// tenant claims, owner DSN, model output or shell instructions.
	command := exec.CommandContext(ctx, f.python, f.script, "--url", f.endpoint, "--issue-url", issue.IssueURL, "--digest", issue.IssueSnapshotDigest)
	command.Env = []string{"LANG=C.UTF-8", "PYTHONNOUSERSITE=1"}
	out, err := command.Output()
	if err != nil || len(out) > 256 {
		return fail("MCP_READ_UNCONFIRMED")
	}
	var got struct {
		Digest string `json:"issue_snapshot_digest"`
	}
	d := json.NewDecoder(bytes.NewReader(out))
	d.DisallowUnknownFields()
	if d.Decode(&got) != nil || d.Decode(new(any)) != io.EOF || got.Digest != issue.IssueSnapshotDigest {
		return fail("MCP_READ_UNCONFIRMED")
	}
	if !f.current(ctx, input, identity, principal) {
		return fail("MCP_AUTHORITY_DENIED")
	}
	if _, err = store.ReadDisposableModelReceipt(ctx, cp); err != nil {
		return fail("MCP_MODEL_RECEIPT")
	}
	// The synthetic failure lane stops after a successful provider response
	// and current authority check, but before any receipt write.
	if f.crashBeforeReceipt {
		return f.pauseForCrash(ctx)
	}
	recorded, err := store.RecordDisposableIssueReceipt(ctx, cp, reservation.ToolExecutionID, got.Digest)
	if err != nil || recorded.State != postgres.IssueObservationRecorded {
		return fail("MCP_RECEIPT_UNKNOWN")
	}
	if f.crashMarker != "" {
		// Pause strictly after PostgreSQL commit and before Activity ACK.
		return f.pauseForCrash(ctx)
	}
	return issueToolReceipt{RunID: bound.RunID, AttemptID: bound.AttemptID, TurnID: bound.TurnID,
		IssueDigest: recorded.IssueDigest, ToolExecutionID: recorded.ToolExecutionID}, nil
}

func (f *issueMCPFixture) pauseForCrash(ctx context.Context) (issueToolReceipt, error) {
	if err := os.WriteFile(f.crashMarker, []byte("ready"), 0600); err != nil {
		return issueToolReceipt{}, temporal.NewNonRetryableApplicationError("disposable crash point unavailable", "MCP_CRASH_POINT", nil)
	}
	<-ctx.Done()
	return issueToolReceipt{}, ctx.Err()
}

func TestIssueMCPProbeDoesNotRetryUnconfirmedRead(t *testing.T) {
	for _, failModel := range []bool{false, true} {
		t.Run(fmt.Sprintf("model_failure_%t", failModel), func(t *testing.T) {
			var suite testsuite.WorkflowTestSuite
			env := suite.NewTestWorkflowEnvironment()
			input := startdispatch.ProbeInput{
				TenantID: "disposable-tenant", RunID: "11111111-1111-4111-8111-111111111111",
				RunIntentID: "22222222-2222-4222-8222-222222222222", RequestDigest: "sha256:" + strings.Repeat("a", 64),
			}
			input.WorkflowID = run.ACPWorkflowPrefix + input.RunID
			env.SetStartWorkflowOptions(client.StartWorkflowOptions{ID: input.WorkflowID})
			modelCalls, toolCalls := 0, 0
			env.RegisterActivityWithOptions(func(context.Context, startdispatch.ProbeInput) (startdispatch.ProbeResult, error) {
				modelCalls++
				if failModel {
					return startdispatch.ProbeResult{}, temporal.NewNonRetryableApplicationError("test model failure", "MODEL", nil)
				}
				return startdispatch.ProbeResult{RunID: input.RunID}, nil
			}, activity.RegisterOptions{Name: "BindAdmissionProbe"})
			env.RegisterActivityWithOptions(func(context.Context, startdispatch.ProbeInput, startdispatch.ProbeResult) (issueToolReceipt, error) {
				toolCalls++
				// The actual activity classifies a prior reservation without
				// receipt as non-retryable, even though ACK loss is retried.
				return issueToolReceipt{}, temporal.NewNonRetryableApplicationError("unconfirmed result", "MCP_RECEIPT_UNKNOWN", nil)
			}, activity.RegisterOptions{Name: "ReadDisposableIssueSnapshot"})
			env.ExecuteWorkflow(issueModelAndToolProbe, input)
			wantTools := 1
			if failModel {
				wantTools = 0
			}
			if !env.IsWorkflowCompleted() || env.GetWorkflowError() == nil || modelCalls != 1 || toolCalls != wantTools {
				t.Fatalf("expected failed workflow, one model call and %d tool calls; got %d and %d", wantTools, modelCalls, toolCalls)
			}
		})
	}
}

func TestIssueMCPExactLoopbackRoutes(t *testing.T) {
	for _, candidate := range []string{"https://127.0.0.1:1234/mcp", "http://localhost:1234/mcp", "http://127.0.0.1:1234/mcp?x=y", "http://127.0.0.1:01234/mcp", "http://user@127.0.0.1:1234/mcp"} {
		if exactFixtureRoute(candidate, "http", "/mcp") {
			t.Errorf("unexpected route accepted: %s", candidate)
		}
	}
	if !exactFixtureRoute("http://127.0.0.1:1234/mcp", "http", "/mcp") {
		t.Fatal("exact route denied")
	}
}
