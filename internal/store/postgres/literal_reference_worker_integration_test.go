package postgres_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/startdispatch"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/avaargsh/agent-runtime/internal/workflows"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.temporal.io/sdk/testsuite"
)

// This test launches the literal packaged cmd/worker executable against real
// Temporal and a fresh, non-superuser runtime_dev PostgreSQL database. The
// two mTLS protocol peers are controlled fixtures; the separate source-pinned
// ACP Golden Path proves the real Decision and Guard authorities.
func TestLiteralReferenceWorkerAuthorityAdmission(t *testing.T) {
	bin, dsn := os.Getenv("RUNTIME_LITERAL_WORKER_BIN"), os.Getenv("RUNTIME_LITERAL_WORKER_DSN")
	if bin == "" || dsn == "" {
		t.Skip("literal worker and isolated runtime_dev required")
	}
	if !filepath.IsAbs(bin) {
		t.Fatal("absolute literal worker required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	temporal, err := testsuite.StartDevServer(ctx, testsuite.DevServerOptions{CachedDownload: testsuite.CachedDownload{Version: "v1.10.0"}, DBFilename: filepath.Join(t.TempDir(), "workflow.db"), LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	defer temporal.Stop()
	c := temporal.Client()
	command := testIntent()
	command.Input = []byte(`{"objective":"sre_incident_triage","service":"payments","signal":"latency"}`)
	principal := trustedSnapshot()
	principal.ActorID = principal.SubjectID
	cfg, err := startdispatch.LocalReferenceConfig(dsn, temporal.FrontendHostPort(), command.TenantID)
	if err != nil {
		t.Fatal("literal test requires the exact isolated startup profile")
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var validRole, fresh bool
	if err := pool.QueryRow(ctx, `SELECT NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls),
        to_regclass('public.runs') IS NULL FROM pg_roles WHERE rolname=current_user`).Scan(&validRole, &fresh); err != nil || !validRole || !fresh {
		t.Fatal("literal fixture requires an empty database and nonprivileged Runtime role")
	}
	store := postgres.New(pool)
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM runs").Scan(&n); err != nil || n != 0 {
		t.Fatal("literal fixture database not fresh")
	}
	accepted, err := store.AcceptIntentWithPrincipal(ctx, command, principal)
	if err != nil {
		t.Fatal(err)
	}
	ref := acceptedDecisionRef(accepted)
	var revoked atomic.Bool
	var verifies atomic.Int64
	var inspections atomic.Int64
	decisionPeer := literalAuthorityTLS(t, "decision", "spiffe://local.test/decision", "spiffe://local.test/runtime-decision", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if revoked.Load() {
			w.WriteHeader(403)
			return
		}
		path := strings.TrimPrefix(r.URL.Path, "/internal/v1/decision-turns/")
		parts := strings.Split(path, "/")
		if len(parts) < 2 || parts[0] != ref.RunID || r.Method != "GET" {
			w.WriteHeader(403)
			return
		}
		a, err := store.GetDecisionAuthority(r.Context(), ref.TenantID, ref.RunID, parts[1])
		if err != nil {
			w.WriteHeader(403)
			return
		}
		receipt := testContinuationReceipt(t, a)
		record := map[string]any{"decision_id": receipt.DecisionID, "tenant_id": a.TenantID, "subject_id": a.SubjectID, "agent_id": a.AgentID, "session_id": a.SessionID, "run_id": a.RunID, "invocation_id": a.InvocationID, "status": "PROPOSED",
			"plan": map[string]any{"plan_id": "local-plan", "plan_hash": receipt.PlanHash, "steps": []any{
				map[string]any{"step_id": "local-metrics-step", "kind": "OBSERVE_METRICS", "target_ref": "payments", "read_only": true, "capability": map[string]any{"id": "sre.metrics.read", "version": "1.0.0", "effect_class": "read_only", "idempotency": "safe", "tenant_scoped": true}},
			}}}
		raw, _ := json.Marshal(record)
		h := sha256.Sum256(raw)
		receipt.RecordSHA256 = hex.EncodeToString(h[:])
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if len(parts) == 3 && parts[2] == "verify" {
			verifies.Add(1)
			_ = json.NewEncoder(w).Encode(receipt)
			return
		}
		if len(parts) == 2 {
			inspections.Add(1)
			_ = json.NewEncoder(w).Encode(struct {
				Status string          `json:"status"`
				Record json.RawMessage `json:"record"`
			}{"FOUND", raw})
			return
		}
		w.WriteHeader(404)
	}))
	var calls atomic.Int64
	var mu sync.Mutex
	var previous []byte
	var previousKey string
	const operation = "11111111-2222-4333-8444-555555555556"
	guardPeer := literalAuthorityTLS(t, "guard", "spiffe://local.test/guard", "spiffe://local.test/runtime-guard", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		var selector struct {
			RunID       string          `json:"run_id"`
			PlanID      string          `json:"plan_id"`
			StepID      string          `json:"step_id"`
			ResourceRef string          `json:"resource_ref"`
			Arguments   json.RawMessage `json:"arguments"`
			Capability  struct{ ID, Version string }
		}
		key := r.Header.Get("Idempotency-Key")
		if r.Method != "POST" || r.URL.Path != "/v1/action-submissions" || json.Unmarshal(body, &selector) != nil || selector.RunID != ref.RunID || selector.PlanID != "local-plan" ||
			selector.StepID != "local-metrics-step" || selector.ResourceRef != "payments" || selector.Capability.ID != "sre.metrics.read" || selector.Capability.Version != "1.0.0" || string(selector.Arguments) != "{}" || key == "" {
			t.Error("unexpected literal worker selector")
			w.WriteHeader(403)
			return
		}
		var state, op string
		if err := pool.QueryRow(r.Context(), "SELECT state,guard_operation_id FROM runtime_proposals WHERE tenant_id=$1 AND guard_submission_key=$2", ref.TenantID, key).Scan(&state, &op); err != nil || state != "COMMIT_AUTHORIZED" || op != "" {
			t.Errorf("network before commit or premature link: %s %s %v", state, op, err)
			w.WriteHeader(403)
			return
		}
		mu.Lock()
		first := previous == nil
		if first {
			previous = bytes.Clone(body)
			previousKey = key
		} else if !bytes.Equal(body, previous) || key != previousKey {
			t.Error("lost response changed bytes or key")
		}
		mu.Unlock()
		calls.Add(1)
		if first {
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		io.WriteString(w, `{"operation_id":"`+operation+`","status":"ACCEPTED"}`)
	}))
	auth := map[string]any{"schema": "runtime.reference-authority.v1", "decision": decisionPeer, "guard": guardPeer, "metrics": map[string]string{
		"agent_release_id": command.AgentReleaseID, "config_digest": principal.ConfigDigest, "policy_revision": principal.PolicyRevision,
		"resource_ref": "payments", "policy_digest": "sha256:" + strings.Repeat("d", 64), "approval_policy_ref": "local-metrics-review"}}
	configPath := filepath.Join(t.TempDir(), "authority.json")
	data, _ := json.Marshal(auth)
	if err := os.WriteFile(configPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	start := func() (*exec.Cmd, *os.File) {
		t.Helper()
		log, err := os.Create(filepath.Join(t.TempDir(), "worker.log"))
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(ctx, bin)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "RUNTIME_DEV_REFERENCE_ENABLE=true", "RUNTIME_DEV_REFERENCE_TENANT=" + ref.TenantID,
			"DATABASE_URL=" + dsn, "TEMPORAL_ADDRESS=" + temporal.FrontendHostPort(), "RUNTIME_DEV_REFERENCE_AUTHORITY_CONFIG=" + configPath}
		cmd.Stdout, cmd.Stderr = log, log
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		return cmd, log
	}
	process, log := start()
	defer func() {
		if process != nil {
			_ = process.Process.Kill()
			_ = process.Wait()
			_ = log.Close()
		}
	}()
	execution, err := startdispatch.StartOrInspectAcceptedDecision(ctx, store, c, ref)
	if err != nil {
		t.Fatal(err)
	}
	query := func(phase string) run.DecisionCheckpoint {
		t.Helper()
		for ctx.Err() == nil {
			var cp run.DecisionCheckpoint
			q, err := c.QueryWorkflow(ctx, ref.WorkflowID, execution, workflows.AcceptedDecisionCheckpointQuery)
			if err == nil && q.Get(&cp) == nil && cp.Phase == phase {
				return cp
			}
			time.Sleep(100 * time.Millisecond)
		}
		data, _ := os.ReadFile(log.Name())
		t.Fatalf("literal Worker did not reach %s: %s", phase, data)
		return run.DecisionCheckpoint{}
	}
	first := query(run.DecisionWaitingAuthority)
	if err := c.SignalWorkflow(ctx, ref.WorkflowID, execution, workflows.AcceptedDecisionReadySignal, map[string]string{"endpoint": "https://untrusted.invalid"}); err != nil {
		t.Fatal(err)
	}
	cp := query(run.DecisionAccepted)
	if cp.RunID != first.RunID || cp.AttemptID != first.AttemptID || cp.TurnID != first.TurnID {
		t.Fatal("literal worker changed canonical identity")
	}
	// Replace the actual process after durable Decision acceptance. The
	// same Temporal Workflow must survive and consume only a wake hint.
	if err := process.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := process.Wait(); err == nil {
		t.Fatal("expected killed Worker")
	}
	_ = log.Close()
	process, log = start()
	if err := c.SignalWorkflow(ctx, ref.WorkflowID, execution, workflows.GuardAdmissionReadySignal, map[string]string{"capability": "workspace.write", "endpoint": "https://untrusted.invalid"}); err != nil {
		t.Fatal(err)
	}
	var got run.GuardAdmissionCheckpoint
	for ctx.Err() == nil {
		q, err := c.QueryWorkflow(ctx, ref.WorkflowID, execution, workflows.GuardAdmissionCheckpointQuery)
		if err == nil && q.Get(&got) == nil && got.Phase == run.GuardAdmissionLinked {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !got.Matches(cp) || got.OperationID != operation || calls.Load() != 2 || verifies.Load() < 3 || inspections.Load() != 2 {
		data, _ := os.ReadFile(log.Name())
		t.Fatalf("literal Worker admission/recovery not complete: %+v calls=%d verify=%d inspect=%d %s", got, calls.Load(), verifies.Load(), inspections.Load(), data)
	}
	var proposals, links, audits int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM runtime_proposals WHERE run_id=$1::uuid),(SELECT count(*) FROM runtime_execution_outbox WHERE run_id=$1::uuid AND event_type='GuardOperationLinked'),(SELECT count(*) FROM runtime_security_audit_events WHERE proposal_id=$2)`, ref.RunID, got.ProposalID).Scan(&proposals, &links, &audits); err != nil || proposals != 1 || links != 1 || audits != 4 {
		t.Fatalf("literal ledger mismatch %d/%d/%d %v", proposals, links, audits, err)
	}
	revoked.Store(true)
	if err := c.SignalWorkflow(ctx, ref.WorkflowID, execution, workflows.GuardAdmissionReadySignal, nil); err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)
	if calls.Load() != 2 {
		t.Fatal("linked workflow dispatched twice")
	}
	if err := c.CancelWorkflow(ctx, ref.WorkflowID, execution); err != nil {
		t.Fatal(err)
	}
	if err := c.GetWorkflow(ctx, ref.WorkflowID, execution).Get(ctx, nil); err == nil {
		t.Fatal("admission treated as business success")
	}
	var lifecycle string
	if err := pool.QueryRow(ctx, "SELECT status FROM runs WHERE run_id=$1::uuid", ref.RunID).Scan(&lifecycle); err != nil || lifecycle != "CANCELLED" {
		t.Fatal("cancellation not reconciled")
	}
	t.Logf("LITERAL_REFERENCE_WORKER_ADMISSION_PASS run=%s attempt=%s turn=%s operation=%s actual_worker_sigkill=true postgres=real temporal=real mtls=fixture peers=fixture audit=4 effects=0", ref.RunID, cp.AttemptID, cp.TurnID, got.OperationID)
}

func literalAuthorityTLS(t *testing.T, name, serverID, clientID string, handler http.Handler) map[string]string {
	t.Helper()
	dir := t.TempDir()
	now := time.Now()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	issue := func(serial int64, peer string, usage x509.ExtKeyUsage) (tls.Certificate, []byte, []byte) {
		t.Helper()
		p, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(peer)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, URIs: []*url.URL{u}}
		if usage == x509.ExtKeyUsageServerAuth {
			leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		raw, err := x509.CreateCertificate(rand.Reader, leaf, ca, p, key)
		if err != nil {
			t.Fatal(err)
		}
		pk, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: k}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})
	}
	serverCert, _, _ := issue(2, serverID, x509.ExtKeyUsageServerAuth)
	_, clientCert, clientKey := issue(3, clientID, x509.ExtKeyUsageClientAuth)
	write := func(f string, b []byte) string {
		p := filepath.Join(dir, name+"-"+f)
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) != 1 || len(r.TLS.PeerCertificates[0].URIs) != 1 || r.TLS.PeerCertificates[0].URIs[0].String() != clientID {
			w.WriteHeader(403)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	return map[string]string{"origin": server.URL, "peer": serverID, "ca_file": write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})), "cert_file": write("client.pem", clientCert), "key_file": write("client.key", clientKey)}
}
