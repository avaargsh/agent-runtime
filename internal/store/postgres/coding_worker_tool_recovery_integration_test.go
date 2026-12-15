package postgres_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/jackc/pgx/v5/pgxpool"
)

const syntheticToolClient = `
import argparse, http.client, json, urllib.parse
p = argparse.ArgumentParser()
for name in ("url", "issue-url", "digest"):
    p.add_argument("--" + name, required=True)
a = p.parse_args()
u = urllib.parse.urlsplit(a.url)
assert u.port and a.url == f"http://127.0.0.1:{u.port}/mcp"
c = http.client.HTTPConnection("127.0.0.1", u.port, timeout=3)
try:
    c.request("POST", "/mcp", json.dumps({"issue_url": a.issue_url, "digest": a.digest}),
              {"Content-Type": "application/json"})
    r = c.getresponse()
    raw = r.read(257)
    assert r.status == 200 and len(raw) <= 256
    print(raw.decode("utf-8"))
finally:
    c.close()
`

// The subprocess transport and sources are synthetic, not a claim about a
// deployed MCP server, real inference or the external ACP catalog. The Worker
// processes, PostgreSQL, Temporal, TLS and recovery code are real. The same
// after-commit recovery path is separately exercised by the external ACP gate.
func TestCodingWorkerPersistsIssueObservationWithLocalHTTPFixture(t *testing.T) {
	if os.Getenv("RUNTIME_TEMPORAL_INTEGRATION") != "1" {
		t.Skip("requires real disposable PostgreSQL and Temporal")
	}
	cfg, err := pgxpool.ParseConfig(os.Getenv("TEST_DATABASE_URL"))
	if err != nil || cfg.ConnConfig.Host != "127.0.0.1" || os.Getenv("TEST_DATABASE_URL") == "" {
		t.Fatal("tool fixture requires a disposable loopback PostgreSQL database")
	}
	python, err := exec.LookPath("python3")
	if err != nil || !filepath.IsAbs(python) {
		t.Fatal("tool fixture requires Python 3 with its standard library")
	}
	for _, mode := range []string{"committed", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			pool, store := newTestStore(t)
			ctx, cancel := context.WithTimeout(context.Background(), 85*time.Second)
			defer cancel()
			cmd := testIntent()
			cmd.Input = []byte(disposableCodingIssueFixture)
			issue, _, err := run.DecodeDisposableIssueInput(cmd.Input)
			if err != nil {
				t.Fatal(err)
			}
			principal := trustedSnapshot()
			receipt, err := store.AcceptIntentWithPrincipal(ctx, cmd, principal)
			if err != nil {
				t.Fatal(err)
			}
			var modelCalls, toolCalls, authorityCalls atomic.Int32
			provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/v1/chat/completions":
					modelCalls.Add(1)
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"model":"local-smollm2","choices":[{"finish_reason":"stop","message":{"content":"Hello!"}}],"usage":{"completion_tokens":3}}`)
				case r.Method == http.MethodPost && r.URL.Path == "/mcp":
					toolCalls.Add(1)
					var body struct {
						IssueURL string `json:"issue_url"`
						Digest   string `json:"digest"`
					}
					d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
					d.DisallowUnknownFields()
					if d.Decode(&body) != nil || d.Decode(new(any)) != io.EOF || body.IssueURL != issue.IssueURL || body.Digest != issue.IssueSnapshotDigest {
						http.Error(w, "unexpected synthetic source selectors", http.StatusBadRequest)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					// Return the source's independently fixed digest, not an echo.
					_ = json.NewEncoder(w).Encode(map[string]string{"issue_snapshot_digest": issue.IssueSnapshotDigest})
				default:
					http.NotFound(w, r)
				}
			}))
			defer provider.Close()
			const serverID = "spiffe://example.org/acp-issue-tool"
			const clientID = "spiffe://example.org/runtime-issue-tool"
			ca, roots, serverCert, clientCert := recoveryMTLSCertificates(t, []string{serverID}, []string{clientID})
			authority := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				authorityCalls.Add(1)
				if r.Method != http.MethodGet || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 ||
					len(r.TLS.PeerCertificates) == 0 || len(r.TLS.PeerCertificates[0].URIs) != 1 ||
					r.TLS.PeerCertificates[0].URIs[0].String() != clientID ||
					r.URL.Path != "/internal/v1/run-authority/"+receipt.RunIntentID ||
					r.URL.Query().Get("run_id") != receipt.RunID || r.URL.Query().Get("request_digest") != receipt.RequestDigest {
					http.Error(w, "unexpected synthetic authority binding", http.StatusForbidden)
					return
				}
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(issueToolAuthority{Schema: "acp.run-authority.v1", Tenant: cmd.TenantID,
					Intent: cmd.RunIntentID, Run: receipt.RunID, Digest: cmd.RequestDigest, Project: principal.ProjectID,
					Agent: cmd.AgentID, Release: cmd.AgentReleaseID, Session: cmd.SessionID, Principal: "synthetic-principal",
					Subject: principal.SubjectID, Actor: principal.ActorID, Policy: principal.PolicyRevision, Config: principal.ConfigDigest})
			}))
			authority.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
			authority.StartTLS()
			defer authority.Close()
			dir := t.TempDir()
			write := func(name string, data []byte) string {
				t.Helper()
				path := filepath.Join(dir, name)
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
				return path
			}
			key, err := x509.MarshalPKCS8PrivateKey(clientCert.PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("RUNTIME_ISSUE_MCP_URL", provider.URL+"/mcp")
			t.Setenv("RUNTIME_ISSUE_MCP_PYTHON", python)
			t.Setenv("RUNTIME_ISSUE_MCP_SCRIPT", write("synthetic_tool.py", []byte(syntheticToolClient)))
			t.Setenv("RUNTIME_ISSUE_MCP_AUTHORITY", authority.URL)
			t.Setenv("RUNTIME_ISSUE_MCP_CA", write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})))
			t.Setenv("RUNTIME_ISSUE_MCP_CERT", write("client.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientCert.Certificate[0]})))
			t.Setenv("RUNTIME_ISSUE_MCP_KEY", write("client.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})))
			existing, err := validateExistingModelRun(ctx, pool, store, receipt.TenantID, receipt.RunIntentID, receipt.RequestDigest, receipt.RunID)
			if err != nil {
				t.Fatal(err)
			}
			runExistingModelWorkerRecovery(t, ctx, pool, store, existing, provider.URL+"/v1/chat/completions", false, false, mode)
			if modelCalls.Load() != 1 || toolCalls.Load() != 1 || authorityCalls.Load() != 3 {
				t.Fatalf("expected exactly 1 model, 1 tool and 3 authority calls; got %d/%d/%d", modelCalls.Load(), toolCalls.Load(), authorityCalls.Load())
			}
			var runs, starts, delivered, attempts, turns, checkpoints, effects int
			err = pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM runs),
				(SELECT count(*) FROM runtime_outbox WHERE event_type='RUN_START_REQUESTED'),
				(SELECT count(delivered_at) FROM runtime_outbox WHERE event_type='RUN_START_REQUESTED'),
				(SELECT count(*) FROM runtime_run_attempts),
				(SELECT count(*) FROM runtime_decision_turns),
				(SELECT count(*) FROM runtime_coding_checkpoints),
				(SELECT count(*) FROM runtime_execution_outbox)`).
				Scan(&runs, &starts, &delivered, &attempts, &turns, &checkpoints, &effects)
			if err != nil || runs != 1 || starts != 1 || delivered != 1 || attempts != 1 || turns != 1 || checkpoints != 1 || effects != 0 {
				t.Fatalf("tool recovery changed execution identity/effects: %d/%d/%d/%d/%d/%d/%d (%v)", runs, starts, delivered, attempts, turns, checkpoints, effects, err)
			}
			t.Logf("RUNTIME_LOCAL_TOOL_CALL_COUNTS_PASS: mode=%s model=1 tool=1 authority=3", mode)
		})
	}
}
