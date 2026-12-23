package postgres_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/activities"
	"github.com/avaargsh/agent-runtime/internal/decision"
	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/avaargsh/agent-runtime/internal/workflows"
	"github.com/jackc/pgx/v5/pgxpool"
	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/worker"
	"go.temporal.io/sdk/workflow"
)

func liveContinuationClient(t *testing.T, dir, keyPath string) *decision.ContinuationClient {
	t.Helper()
	origin, err := os.ReadFile(filepath.Join(dir, "origin"))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(filepath.Join(dir, "decision-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("missing test Decision CA")
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "worker-cert.pem"), keyPath)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decision.NewContinuationClient(string(origin), "spiffe://example.org/decision-api", roots, cert)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// Only this isolated subprocess runs the actual Activity with a fault hook.
// It blocks after the committed CAS and before the Activity ACK, allowing the
// parent to kill the worker. No failure is simulated inside the repository.
func TestVerifiedDecisionContinuationWorkerProcess(t *testing.T) {
	if os.Getenv("RUNTIME_CONTINUATION_WORKER") != "1" {
		t.Skip("external live Decision recovery subprocess only")
	}
	timeout := 2 * time.Minute
	if os.Getenv("GUARD_EXTERNAL_METRICS_EFFECT") == "1" {
		timeout = 3 * time.Minute
		if os.Getenv("GUARD_EXTERNAL_KNOWN_READ") == "1" {
			timeout = 5 * time.Minute // isolated coordination only
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	required := func(name string) string {
		t.Helper()
		v := os.Getenv(name)
		if v == "" {
			t.Fatalf("missing isolated worker configuration %s", name)
		}
		return v
	}
	cfg, err := pgxpool.ParseConfig(required("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = required("RUNTIME_CONTINUATION_SCHEMA")
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	c, err := client.Dial(client.Options{HostPort: required("RUNTIME_CONTINUATION_TEMPORAL")})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	store := postgres.New(pool)
	actual := &activities.DecisionContinuation{Store: store,
		Client: liveContinuationClient(t, required("RUNTIME_CONTINUATION_DIR"), required("RUNTIME_CONTINUATION_KEY"))}
	marker := required("RUNTIME_CONTINUATION_MARKER")
	w := worker.New(c, workflows.AcceptedDecisionQueue, worker.Options{})
	w.RegisterWorkflowWithOptions(workflows.AcceptedDecision, workflow.RegisterOptions{Name: workflows.AcceptedDecisionWorkflow})
	w.RegisterActivity(&activities.DecisionPreparation{Store: store})
	w.RegisterActivityWithOptions(func(ctx context.Context, cp run.DecisionCheckpoint) (run.DecisionCheckpoint, error) {
		got, err := actual.ContinueAcceptedDecision(ctx, cp)
		if err != nil {
			return run.DecisionCheckpoint{}, err
		}
		if err := os.WriteFile(marker+".tmp", []byte(got.DecisionID), 0600); err != nil {
			return run.DecisionCheckpoint{}, err
		}
		if err := os.Rename(marker+".tmp", marker); err != nil {
			return run.DecisionCheckpoint{}, err
		}
		<-ctx.Done()
		return run.DecisionCheckpoint{}, ctx.Err()
	}, activity.RegisterOptions{Name: "ContinueAcceptedDecision"})
	if err := w.Start(); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	<-ctx.Done()
	t.Fatal("continuation Worker was not killed")
}

func waitContinuationFixture(t *testing.T, ctx context.Context, path string, limit time.Duration) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	for {
		if (filepath.Base(path) == "source-revoked" || filepath.Base(path) == "guard-known-read-ready") && os.Getenv("GUARD_EXTERNAL_METRICS_EFFECT") == "1" {
			if _, err := os.Stat(filepath.Join(filepath.Dir(path), "decision-fixture-failed")); err == nil {
				t.Fatal("independent Decision/Guard fixture failed")
			}
		}
		b, err := os.ReadFile(path)
		if err == nil && len(b) != 0 {
			return b
		}
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("missing continuation fixture marker %s", filepath.Base(path))
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// The independently compiled Decision test owns its database and real
// source registries. Runtime owns its DB, private key and Temporal Worker;
// only public CSR/certificates and synchronization markers are exchanged.
func recoverLiveDecisionContinuation(t *testing.T, ctx context.Context, pool *pgxpool.Pool, c client.Client,
	frontend string, cp run.DecisionCheckpoint, dsn, schema string, verify *exec.Cmd,
) (worker.Worker, run.DecisionCheckpoint, []byte) {
	t.Helper()
	dir, privateDir := t.TempDir(), t.TempDir()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := url.Parse("spiffe://example.org/runtime-worker")
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{URIs: []*url.URL{id}}, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(privateDir, "worker-key.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "worker.csr"), csr, 0600); err != nil {
		t.Fatal(err)
	}
	verify.Env = append(verify.Env, "DECISION_LIVE_RUNTIME_CONTINUATION_DIR="+dir)
	boundConfig := ""
	if os.Getenv("RUNTIME_GUARD_SUBMISSION") == "1" {
		boundConfig = os.Getenv("DECISION_LIVE_GUARD_BOUND_CONFIG")
		if boundConfig == "" {
			t.Fatal("bound fixture required for Runtime submission")
		}
	}
	if boundConfig != "" {
		verify.Env = append(verify.Env, "DECISION_LIVE_GUARD_RUNTIME_BRIDGE=1")
	}
	var log bytes.Buffer
	verify.Stdout, verify.Stderr = &log, &log
	if err := verify.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			_ = verify.Process.Kill()
			_ = verify.Wait()
			t.Logf("Decision process evidence on failure:\n%s", log.Bytes())
			if os.Getenv("GUARD_EXTERNAL_KNOWN_READ") == "1" {
				for _, phase := range []string{"verified", "revoked"} {
					if raw, e := os.ReadFile(filepath.Join(dir, "guard-"+phase+".log")); e == nil {
						t.Logf("Guard driver progress %s:\n%s", phase, raw)
					}
				}
			}

		}
	}()
	waitContinuationFixture(t, ctx, filepath.Join(dir, "origin"), 30*time.Second)
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(privateDir, "acceptance-committed")
	child := exec.CommandContext(ctx, bin, "-test.v", "-test.run=^TestVerifiedDecisionContinuationWorkerProcess$")
	child.Env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"),
		"TEST_DATABASE_URL=" + dsn,
		"RUNTIME_CONTINUATION_WORKER=1",
		"RUNTIME_CONTINUATION_SCHEMA=" + schema,
		"RUNTIME_CONTINUATION_TEMPORAL=" + frontend,
		"RUNTIME_CONTINUATION_DIR=" + dir,
		"RUNTIME_CONTINUATION_KEY=" + keyPath,
		"RUNTIME_CONTINUATION_MARKER=" + marker,
	}
	var workerLog bytes.Buffer
	child.Stdout, child.Stderr = &workerLog, &workerLog
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	childWaited := false
	defer func() {
		if !childWaited {
			_ = child.Process.Kill()
			_ = child.Wait()
			t.Logf("worker process evidence on failure:\n%s", workerLog.Bytes())
		}
	}()
	// A reachable Decision server is not evidence that a DecisionRecord was
	// committed. Wait for its separate real signed-source/ledger checks before
	// delivering the hint. A wake contains no receipt or trusted data.
	committed := string(waitContinuationFixture(t, ctx, filepath.Join(dir, "decision-committed"), 35*time.Second))
	if committed == "" || !strings.HasPrefix(committed, "dec_") {
		t.Fatal("missing independently committed DecisionRecord identity")
	}
	if err := c.SignalWorkflow(ctx, cp.WorkflowID, cp.ExecutionID, workflows.AcceptedDecisionReadySignal, nil); err != nil {
		t.Fatal(err)
	}
	decisionID := string(waitContinuationFixture(t, ctx, marker, 35*time.Second))
	var durable run.DecisionContinuationReceipt
	var receipt []byte
	if err := pool.QueryRow(ctx, "SELECT receipt FROM runtime_decision_acceptances WHERE tenant_id=$1 AND run_id=$2::uuid", cp.TenantID, cp.RunID).Scan(&receipt); err != nil ||
		json.Unmarshal(receipt, &durable) != nil || durable.Validate() != nil ||
		durable.DecisionID != decisionID || durable.Authority.ExecutionID != cp.ExecutionID ||
		durable.Authority.AttemptID != cp.AttemptID || durable.Authority.TurnID != cp.TurnID {
		t.Fatalf("worker marker lacks exact committed acceptance: %v", err)
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	killErr := child.Wait()
	childWaited = true
	var exit *exec.ExitError
	if !errors.As(killErr, &exit) || exit.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("expected real continuation Worker SIGKILL: %v", killErr)
	}
	store := postgres.New(pool)
	actual := &activities.DecisionContinuation{Store: store, Client: liveContinuationClient(t, dir, keyPath)}
	w := worker.New(c, workflows.AcceptedDecisionQueue, worker.Options{})
	w.RegisterWorkflowWithOptions(workflows.AcceptedDecision, workflow.RegisterOptions{Name: workflows.AcceptedDecisionWorkflow})
	w.RegisterActivity(&activities.DecisionPreparation{Store: store})
	// Record the real post-SIGKILL attempt result, not merely the Workflow
	// projection. Errors here are the evidence needed to fix lost-ACK recovery.
	w.RegisterActivityWithOptions(func(ctx context.Context, cp run.DecisionCheckpoint) (run.DecisionCheckpoint, error) {
		got, err := actual.ContinueAcceptedDecision(ctx, cp)
		if err != nil {
			t.Logf("TRACE recovered Decision Activity denied: %v", err)
		} else {
			t.Logf("TRACE recovered Decision Activity accepted: id=%s record=%s", got.DecisionID, got.RecordSHA256)
		}
		return got, err
	}, activity.RegisterOptions{Name: "ContinueAcceptedDecision"})
	var guardActivity atomic.Pointer[activities.GuardAdmission]
	if os.Getenv("GUARD_EXTERNAL_KNOWN_READ") == "1" {
		w.RegisterActivityWithOptions(func(ctx context.Context, cp run.DecisionCheckpoint) (run.GuardAdmissionCheckpoint, error) {
			a := guardActivity.Load()
			if a == nil {
				return run.GuardAdmissionCheckpoint{}, run.ErrDecisionPreparationDenied
			}
			return a.AdmitMetrics(ctx, cp)
		}, activity.RegisterOptions{Name: "AdmitMetrics"})
		w.RegisterActivityWithOptions(func(ctx context.Context, cp run.DecisionCheckpoint, link run.GuardAdmissionCheckpoint) (run.KnownReadCheckpoint, error) {
			a := guardActivity.Load()
			if a == nil {
				return run.KnownReadCheckpoint{}, run.ErrDecisionPreparationDenied
			}
			return a.CompleteKnownRead(ctx, cp, link)
		}, activity.RegisterOptions{Name: "CompleteKnownRead"})
	}
	if err := w.Start(); err != nil {
		t.Fatal(err)
	}
	success := false
	defer func() {
		if !success && w != nil {
			w.Stop()
		}
	}()
	var result run.DecisionCheckpoint
	deadline := time.Now().Add(135 * time.Second)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		q, err := c.QueryWorkflow(ctx, cp.WorkflowID, cp.ExecutionID, workflows.AcceptedDecisionCheckpointQuery)
		if err == nil && q.Get(&result) == nil && result.Phase == run.DecisionAccepted {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if result.Phase != run.DecisionAccepted {
		// Record the real Temporal scheduling and Activity failure history
		// before treating a stuck continuation as an implementation success.
		hctx, cancelHistory := context.WithTimeout(context.Background(), 5*time.Second)
		history := c.GetWorkflowHistory(hctx, cp.WorkflowID, cp.ExecutionID, false, enumspb.HISTORY_EVENT_FILTER_TYPE_ALL_EVENT)
		for n := 0; n < 100 && history.HasNext(); n++ {
			event, historyErr := history.Next()
			if historyErr != nil {
				t.Logf("TRACE recovery Temporal history unavailable: %v", historyErr)
				break
			}
			if event.GetActivityTaskFailedEventAttributes() != nil ||
				event.GetActivityTaskTimedOutEventAttributes() != nil ||
				event.GetActivityTaskCompletedEventAttributes() != nil ||
				event.GetActivityTaskScheduledEventAttributes() != nil {
				t.Logf("TRACE recovery Temporal event: type=%s id=%d failed=%v timeout=%v", event.GetEventType().String(),
					event.GetEventId(), event.GetActivityTaskFailedEventAttributes(), event.GetActivityTaskTimedOutEventAttributes())
			}
		}
		cancelHistory()
	}
	original := result
	original.Phase = run.DecisionWaitingAuthority
	original.DecisionID, original.RecordSHA256, original.PlanHash = "", "", ""
	if original != cp || result.Phase != run.DecisionAccepted || result.DecisionID != durable.DecisionID ||
		result.RecordSHA256 != durable.RecordSHA256 || result.PlanHash != durable.PlanHash {
		t.Fatalf("real Worker recovery failed: %+v", result)
	}
	var count int
	var lifecycle string
	if err := pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM runtime_decision_acceptances),status FROM runs WHERE run_id=$1::uuid", cp.RunID).Scan(&count, &lifecycle); err != nil ||
		count != 1 || lifecycle != "RUNNING" {
		t.Fatalf("continuation duplicated or completed Run: %d %s %v", count, lifecycle, err)
	}
	desc, err := c.DescribeWorkflowExecution(ctx, cp.WorkflowID, cp.ExecutionID)
	if err != nil || desc.GetWorkflowExecutionInfo().GetStatus() != enumspb.WORKFLOW_EXECUTION_STATUS_RUNNING {
		t.Fatal("nonterminal continuation completed canonical Workflow")
	}
	if err := os.WriteFile(filepath.Join(dir, "runtime-accepted"), []byte("accepted"), 0600); err != nil {
		t.Fatal(err)
	}
	var verifyRevokedGuard func()
	var literal *exec.Cmd
	var literalLog *os.File
	defer func() {
		if literal != nil && literal.Process != nil {
			_ = literal.Process.Kill()
			_ = literal.Wait()
		}
		if literalLog != nil {
			_ = literalLog.Close()
			if !success {
				raw, _ := os.ReadFile(literalLog.Name())
				t.Logf("installed Worker failure: %s", raw)
			}
		}
	}()
	if boundConfig != "" {
		verifyRevokedGuard = submitLiveGuardProposal(t, ctx, pool, result, durable, actual.Client, dir, boundConfig, func(a *activities.GuardAdmission, offer literalGuardOffer) {
			bin := os.Getenv("RUNTIME_LITERAL_COMPOSED_WORKER")
			if bin == "" {
				guardActivity.Store(a)
				return
			}
			if !filepath.IsAbs(bin) || os.Getenv("GUARD_EXTERNAL_KNOWN_READ") != "1" {
				t.Fatal("literal Worker requires exact positive local lane")
			}
			u, e := url.Parse(dsn)
			if e != nil || u.Path != "/runtime_dev" || u.Hostname() != "127.0.0.1" {
				t.Fatal("literal Worker database scope mismatch")
			}
			password, e := os.ReadFile(os.Getenv("RUNTIME_LITERAL_COMPOSED_PASSWORD_FILE"))
			if e != nil {
				t.Fatal("literal Worker owner credential unavailable")
			}
			u.User = url.UserPassword("runtime_dev", strings.TrimSpace(string(password)))
			u.RawQuery = "sslmode=disable"
			decisionOrigin, e := os.ReadFile(filepath.Join(dir, "origin"))
			if e != nil {
				t.Fatal(e)
			}
			guardCA := filepath.Join(privateDir, "literal-guard-ca.pem")
			if e := os.WriteFile(guardCA, []byte(offer.CA), 0600); e != nil {
				t.Fatal(e)
			}
			cfg := map[string]any{
				"schema":   "runtime.reference-authority.v1",
				"decision": map[string]string{"origin": string(decisionOrigin), "peer": "spiffe://example.org/decision-api", "ca_file": filepath.Join(dir, "decision-ca.pem"), "cert_file": filepath.Join(dir, "worker-cert.pem"), "key_file": keyPath},
				"guard":    map[string]string{"origin": offer.Origin, "peer": "spiffe://platform.example/ns/guard/sa/admission", "ca_file": guardCA, "cert_file": offer.CertFile, "key_file": offer.KeyFile},
				"metrics":  map[string]string{"agent_release_id": a.Binding.AgentReleaseID, "config_digest": a.Binding.ConfigDigest, "policy_revision": a.Binding.PolicyRevision, "resource_ref": a.Binding.ResourceRef, "policy_digest": a.Binding.Policy.PolicyDigest, "approval_policy_ref": a.Binding.Policy.ApprovalPolicyRef},
			}
			raw, e := json.Marshal(cfg)
			if e != nil {
				t.Fatal(e)
			}
			cfgPath := filepath.Join(privateDir, "literal-authority.json")
			if e := os.WriteFile(cfgPath, raw, 0600); e != nil {
				t.Fatal(e)
			}
			// Stop all test-side pollers before transferring to the literal
			// packaged executable on the same queue and durable state.
			w.Stop()
			w = nil
			literal = exec.CommandContext(ctx, bin)
			literal.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "RUNTIME_DEV_REFERENCE_ENABLE=true", "RUNTIME_DEV_REFERENCE_TENANT=" + cp.TenantID,
				"DATABASE_URL=" + u.String(), "TEMPORAL_ADDRESS=" + frontend, "RUNTIME_DEV_REFERENCE_AUTHORITY_CONFIG=" + cfgPath}
			literalLog, e = os.Create(filepath.Join(privateDir, "literal-worker.log"))
			if e != nil {
				t.Fatal(e)
			}
			literal.Stdout, literal.Stderr = literalLog, literalLog
			if e := literal.Start(); e != nil {
				t.Fatal(e)
			}
			prefix := []byte(fmt.Sprintf("%d@", literal.Process.Pid))
			for deadline := time.Now().Add(20 * time.Second); ; {
				ok := true
				for _, kind := range []string{"workflow", "activity"} {
					probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
					probe := exec.CommandContext(probeCtx, "temporal", "--address", frontend, "--output", "json", "task-queue", "describe", "--task-queue", workflows.AcceptedDecisionQueue, "--task-queue-type", kind)
					out, e := probe.Output()
					cancel()
					ok = ok && e == nil && bytes.Contains(out, prefix)
				}
				if ok {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("literal installed Worker not polling both queues")
				}
				time.Sleep(100 * time.Millisecond)
			}
			t.Logf("RUNTIME_LITERAL_SAME_RUN_WORKER_TAKEOVER_PASS run=%s pid=%d", cp.RunID, literal.Process.Pid)
		}, c)
	}
	// This marker follows independent Guard subprocesses for the live
	// four-authority positive, postflight ACL restore and revoked phases.
	// Allow bounded fixture coordination on race-instrumented runners;
	// this is not a production activity, recovery or authorization timeout.
	sourceWait := 45 * time.Second
	if os.Getenv("GUARD_EXTERNAL_METRICS_EFFECT") == "1" {
		sourceWait = 90 * time.Second
	}
	waitContinuationFixture(t, ctx, filepath.Join(dir, "source-revoked"), sourceWait)
	// Even a recovered, committed historical result does not allow new
	// execution after a source revokes its authority.
	current, err := store.GetDecisionAuthority(ctx, cp.TenantID, cp.RunID, cp.TurnID)
	if os.Getenv("GUARD_EXTERNAL_KNOWN_READ") == "1" {
		if err == nil {
			t.Fatal("terminal Run retained execution authority")
		}
		result.Phase = run.KnownReadCommitted
	} else {
		if err != nil || current != durable.Authority {
			t.Fatalf("current business authority changed unexpectedly: %v", err)
		}
		if _, err := actual.Client.Verify(ctx, current); !errors.Is(err, run.ErrDecisionPreparationDenied) {
			t.Fatalf("revoked Evidence re-authorized accepted Decision: %v", err)
		}
	}
	if verifyRevokedGuard != nil {
		verifyRevokedGuard()
	}
	if err := os.WriteFile(filepath.Join(dir, "runtime-denied"), []byte("denied"), 0600); err != nil {
		t.Fatal(err)
	}
	err = verify.Wait()
	waited = true
	if err != nil || !strings.Contains(log.String(), "--- PASS: TestExternalLiveDecisionCore ") {
		t.Fatalf("actual Decision subprocess did not complete: %v %s", err, log.Bytes())
	}
	t.Logf("actual Runtime continuation SIGKILL recovered Run %s Attempt %s Turn %s Decision %s %s; live source revocation denied", cp.RunID, cp.AttemptID, cp.TurnID, result.DecisionID, result.Phase)
	success = true
	return w, result, log.Bytes()
}
