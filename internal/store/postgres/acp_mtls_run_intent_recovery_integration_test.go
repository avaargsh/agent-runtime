package postgres_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/acphttp"
	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/startdispatch"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.temporal.io/sdk/testsuite"
)

const recoveryACPWorkloadID = "spiffe://agent.example/ns/control/sa/agent-control-panel"

// TestAuthenticatedACPRecoversSameRunAfterRuntimeHandlerAndPoolRestart joins
// the real TLS 1.3/mTLS network boundary to PostgreSQL 17 persistence. The
// first Runtime handler accepts a principal-bound Run; after that handler and
// its connection pool are replaced, the authenticated ACP workload inspects
// and replays the same RunIntent and must recover the exact Run/Workflow IDs.
//
// This proves a Runtime process/client-pool restart against a persistent DB.
// It does not simulate a PostgreSQL server restart or a deployed ACP service.
func TestAuthenticatedACPRecoversSameRunAfterRuntimeHandlerAndPoolRestart(t *testing.T) {
	assertAuthenticatedACPRecovery(t, false, false)
}

// A finance-profile admission must use the same authenticated boundary and
// recover the same durable identity without leaking into the legacy queue.
// The input is a routing fixture, not a valid business query or Guard permit.
func TestAuthenticatedACPFinanceAdmissionRecoversSameRun(t *testing.T) {
	assertAuthenticatedACPRecovery(t, true, false)
}

// TestAuthenticatedACPFinanceStartRecovery follows the exact admitted Run into
// real Temporal history. No finance Worker or business Activity is registered.
func TestAuthenticatedACPFinanceStartRecovery(t *testing.T) {
	if os.Getenv("RUNTIME_TEMPORAL_INTEGRATION") != "1" {
		t.Skip("real Temporal CLI dev-server CI only")
	}
	assertAuthenticatedACPRecovery(t, true, true)
}

func assertAuthenticatedACPRecovery(t *testing.T, finance, dispatch bool) {
	t.Helper()
	pool, _ := newTestStore(t)
	timeout := 30 * time.Second
	if dispatch {
		timeout = 3 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	caCert, caPool, serverCert, clientCert := recoveryMTLSCertificates(t, nil, []string{recoveryACPWorkloadID})
	newServer := func(handler http.Handler) *httptest.Server {
		t.Helper()
		server := httptest.NewUnstartedServer(handler)
		server.Config.ErrorLog = log.New(io.Discard, "", 0)
		server.TLS = &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{serverCert},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    caPool,
		}
		server.StartTLS()
		t.Cleanup(server.Close)
		return server
	}
	newClient := func() *http.Client {
		transport := &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			RootCAs:      caPool,
			Certificates: []tls.Certificate{clientCert},
		}}
		t.Cleanup(transport.CloseIdleConnections)
		return &http.Client{Transport: transport, Timeout: 5 * time.Second}
	}
	send := func(client *http.Client, server *httptest.Server, path string, payload []byte) (int, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+path, strings.NewReader(string(payload)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		// This header is deliberately present but is not used as identity.
		req.Header.Set("X-Forwarded-Client-Cert", "spiffe://attacker.example/forged")
		response, err := client.Do(req)
		if err != nil {
			t.Fatalf("authenticated Runtime request: %v", err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, body
	}

	command := testIntent()
	eventType := "RUN_START_REQUESTED"
	if finance {
		command.Input = []byte(`{"schema":"data-agent.finance-query.v1"}`)
		eventType = "RUN_START_REQUESTED_FINANCE_V1"
	}
	principal := trustedSnapshot()
	principal.IssuerSPIFFEID = recoveryACPWorkloadID
	envelope, err := json.Marshal(struct {
		TenantID       string          `json:"tenant_id"`
		RunIntentID    string          `json:"run_intent_id"`
		RequestDigest  string          `json:"request_digest"`
		AgentID        string          `json:"agent_id"`
		AgentReleaseID string          `json:"agent_release_id"`
		SessionID      string          `json:"session_id"`
		Input          json.RawMessage `json:"input"`
		Principal      struct {
			Version        string `json:"version"`
			ProjectID      string `json:"project_id"`
			SubjectID      string `json:"subject_id"`
			ActorID        string `json:"actor_id"`
			PolicyRevision string `json:"policy_revision"`
			ConfigDigest   string `json:"config_digest"`
		} `json:"principal_context"`
	}{
		TenantID: command.TenantID, RunIntentID: command.RunIntentID,
		RequestDigest: command.RequestDigest, AgentID: command.AgentID,
		AgentReleaseID: command.AgentReleaseID, SessionID: command.SessionID,
		Input: json.RawMessage(command.Input),
		Principal: struct {
			Version        string `json:"version"`
			ProjectID      string `json:"project_id"`
			SubjectID      string `json:"subject_id"`
			ActorID        string `json:"actor_id"`
			PolicyRevision string `json:"policy_revision"`
			ConfigDigest   string `json:"config_digest"`
		}{
			Version: principal.Version, ProjectID: principal.ProjectID,
			SubjectID: principal.SubjectID, ActorID: principal.ActorID,
			PolicyRevision: principal.PolicyRevision, ConfigDigest: principal.ConfigDigest,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	firstHandler, err := acphttp.NewHandler(postgres.New(pool), recoveryACPWorkloadID)
	if err != nil {
		t.Fatal(err)
	}
	firstServer := newServer(firstHandler)
	firstClient := newClient()
	status, response := send(firstClient, firstServer, "/internal/v2/run-intents:accept", envelope)
	if status != http.StatusCreated {
		t.Fatalf("initial authenticated acceptance: status=%d body=%s", status, response)
	}
	var accepted struct {
		Status      string `json:"status"`
		TenantID    string `json:"tenant_id"`
		RunIntentID string `json:"run_intent_id"`
		RunID       string `json:"run_id"`
		WorkflowID  string `json:"workflow_id"`
		Created     bool   `json:"created"`
	}
	if err := json.Unmarshal(response, &accepted); err != nil {
		t.Fatal(err)
	}
	if accepted.Status != "FOUND" || !accepted.Created || accepted.RunID == "" ||
		accepted.WorkflowID != run.ACPWorkflowPrefix+accepted.RunID ||
		accepted.TenantID != command.TenantID || accepted.RunIntentID != command.RunIntentID {
		t.Fatalf("invalid initial acceptance receipt: %+v", accepted)
	}
	firstServer.Close()
	firstClient.CloseIdleConnections()

	// A fresh pool and handler model a Runtime process restart. The test
	// database/schema remains durable and is reached through a new pool.
	restartedPool, err := pgxpool.NewWithConfig(ctx, pool.Config())
	if err != nil {
		t.Fatalf("recreate Runtime PostgreSQL pool: %v", err)
	}
	t.Cleanup(restartedPool.Close)
	if err := restartedPool.Ping(ctx); err != nil {
		t.Fatalf("new Runtime pool cannot read durable PostgreSQL state: %v", err)
	}
	restartedHandler, err := acphttp.NewHandler(postgres.New(restartedPool), recoveryACPWorkloadID)
	if err != nil {
		t.Fatal(err)
	}
	restartedServer := newServer(restartedHandler)
	restartedClient := newClient()

	status, response = send(restartedClient, restartedServer, "/internal/v2/run-intents:inspect", envelope)
	if status != http.StatusOK {
		t.Fatalf("authenticated post-restart inspection: status=%d body=%s", status, response)
	}
	var inspected struct {
		Status     string `json:"status"`
		RunID      string `json:"run_id"`
		WorkflowID string `json:"workflow_id"`
		Created    bool   `json:"created"`
	}
	if err := json.Unmarshal(response, &inspected); err != nil {
		t.Fatal(err)
	}
	if inspected.Status != "FOUND" || inspected.Created ||
		inspected.RunID != accepted.RunID || inspected.WorkflowID != accepted.WorkflowID {
		t.Fatalf("post-restart inspection changed canonical identity: accepted=%+v inspected=%+v", accepted, inspected)
	}

	status, response = send(restartedClient, restartedServer, "/internal/v2/run-intents:accept", envelope)
	if status != http.StatusOK {
		t.Fatalf("authenticated post-restart replay: status=%d body=%s", status, response)
	}
	var replayed struct {
		Status     string `json:"status"`
		RunID      string `json:"run_id"`
		WorkflowID string `json:"workflow_id"`
		Created    bool   `json:"created"`
	}
	if err := json.Unmarshal(response, &replayed); err != nil {
		t.Fatal(err)
	}
	if replayed.Status != "FOUND" || replayed.Created ||
		replayed.RunID != accepted.RunID || replayed.WorkflowID != accepted.WorkflowID {
		t.Fatalf("post-restart replay minted or changed identity: %+v", replayed)
	}

	var runs, outbox, principals, allOutbox, attempts int
	if err := restartedPool.QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM runs WHERE run_intent_id=$1::uuid),
			(SELECT count(*) FROM runtime_outbox WHERE aggregate_id=$2::uuid AND event_type=$3 AND delivered_at IS NULL),
			(SELECT count(*) FROM runtime_run_principal_snapshots WHERE run_id=$2::uuid),
			(SELECT count(*) FROM runtime_outbox WHERE aggregate_id=$2::uuid),
			(SELECT count(*) FROM runtime_run_attempts WHERE run_id=$2::uuid)
	`, command.RunIntentID, accepted.RunID, eventType).Scan(&runs, &outbox, &principals, &allOutbox, &attempts); err != nil {
		t.Fatal(err)
	}
	if runs != 1 || outbox != 1 || principals != 1 || allOutbox != 1 || attempts != 0 {
		t.Fatalf("restart/replay changed admission state: runs=%d profile_outbox=%d principals=%d all_outbox=%d attempts=%d",
			runs, outbox, principals, allOutbox, attempts)
	}
	persisted, err := postgres.New(restartedPool).GetRunPrincipalSnapshot(ctx, command.TenantID, accepted.RunID)
	if err != nil || persisted.Validate() != nil || persisted.ProjectID != principal.ProjectID ||
		persisted.SubjectID != principal.SubjectID || persisted.ActorID != principal.ActorID ||
		persisted.PolicyRevision != principal.PolicyRevision || persisted.ConfigDigest != principal.ConfigDigest ||
		persisted.IssuerSPIFFEID != principal.IssuerSPIFFEID {
		t.Fatalf("restart changed immutable principal binding: %v", err)
	}
	if finance {
		t.Log("FINANCE_AUTHENTICATED_ADMISSION_PASS: one Run, one finance Outbox, one principal, zero attempts")
	}

	if dispatch {
		store := postgres.New(restartedPool)
		server, err := testsuite.StartDevServer(ctx, testsuite.DevServerOptions{
			CachedDownload: testsuite.CachedDownload{Version: "v1.10.0"},
			LogLevel:       "error",
		})
		if err != nil {
			t.Fatal(err)
		}
		defer server.Stop()
		lost := &lostStartACK{Client: server.Client()}
		verifier, err := startdispatch.NewDisposableFinanceStart(lost)
		if err != nil {
			t.Fatal(err)
		}
		first, err := startdispatch.DispatchFinanceOnce(ctx, store, verifier, "first", time.Minute, time.Millisecond)
		if !errors.Is(err, startdispatch.ErrUnverifiedStart) || !first.Found || first.Delivered || first.RunID != accepted.RunID || lost.calls != 1 {
			t.Fatalf("authenticated Run lost ACK mismatch: %+v %v starts=%d", first, err, lost.calls)
		}
		// Observe the original server-assigned execution independently of the
		// dispatcher, then wait on the database clock for retry eligibility.
		desc, err := server.Client().DescribeWorkflowExecution(ctx, accepted.WorkflowID, "")
		if err != nil {
			t.Fatal(err)
		}
		original := desc.GetWorkflowExecutionInfo().GetExecution()
		if original.GetWorkflowId() != accepted.WorkflowID || original.GetRunId() == "" {
			t.Fatal("missing original authenticated Workflow execution")
		}
		if _, err := restartedPool.Exec(ctx, `SELECT pg_sleep_until(available_at) FROM runtime_outbox
			WHERE aggregate_id=$1::uuid AND event_type=$2 AND delivered_at IS NULL`, accepted.RunID, eventType); err != nil {
			t.Fatal(err)
		}
		second, err := startdispatch.DispatchFinanceOnce(ctx, postgres.New(restartedPool), verifier, "recovery", time.Minute, time.Millisecond)
		if err != nil || !second.Delivered || second.RunID != accepted.RunID || second.ExecutionID != original.GetRunId() ||
			second.AttemptID == "" || second.TurnID == "" || lost.calls != 1 {
			t.Fatalf("authenticated Run recovery mismatch: %+v %v starts=%d", second, err, lost.calls)
		}
		var status, execution, attempt, turn string
		var delivered, checkpoints, runCount, attemptCount, turnCount int
		err = restartedPool.QueryRow(ctx, `SELECT r.status, a.temporal_execution_id::text, a.run_attempt_id::text, d.turn_id::text,
			(SELECT count(delivered_at) FROM runtime_outbox),
			(SELECT count(*) FROM runtime_decision_checkpoints),
			(SELECT count(*) FROM runs),
			(SELECT count(*) FROM runtime_run_attempts),
			(SELECT count(*) FROM runtime_decision_turns)
			FROM runs r JOIN runtime_run_attempts a ON a.run_id=r.run_id
			JOIN runtime_decision_turns d ON d.run_attempt_id=a.run_attempt_id
			WHERE r.run_id=$1::uuid AND r.tenant_id=$2`, accepted.RunID, command.TenantID).
			Scan(&status, &execution, &attempt, &turn, &delivered, &checkpoints, &runCount, &attemptCount, &turnCount)
		if err != nil || status != "QUEUED" || execution != second.ExecutionID || attempt != second.AttemptID || turn != second.TurnID ||
			delivered != 1 || checkpoints != 0 || runCount != 1 || attemptCount != 1 || turnCount != 1 {
			t.Fatalf("authenticated start durable state mismatch: %s %s/%s/%s delivered=%d checkpoints=%d rows=%d/%d/%d err=%v",
				status, execution, attempt, turn, delivered, checkpoints, runCount, attemptCount, turnCount, err)
		}
		t.Log("FINANCE_AUTHENTICATED_START_RECOVERY_PASS: starts=1 delivered=1 attempts=1 turns=1 checkpoints=0")
	}

	_ = caCert // keep the parsed root explicit in this test's trust setup.
}

func recoveryMTLSCertificates(t *testing.T, serverIDs, clientIDs []string) (*x509.Certificate, *x509.CertPool, tls.Certificate, tls.Certificate) {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	issue := func(serial int64, usage x509.ExtKeyUsage, dns []string, ips []net.IP, identities []string) tls.Certificate {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		uris := make([]*url.URL, 0, len(identities))
		for _, identity := range identities {
			parsed, err := url.Parse(identity)
			if err != nil {
				t.Fatal(err)
			}
			uris = append(uris, parsed)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
			DNSNames: dns, IPAddresses: ips, URIs: uris,
		}
		der, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: key}
	}

	serverCert := issue(2, x509.ExtKeyUsageServerAuth, nil,
		[]net.IP{net.ParseIP("127.0.0.1")}, serverIDs)
	clientCert := issue(3, x509.ExtKeyUsageClientAuth, nil, nil,
		clientIDs)
	return caCert, caPool, serverCert, clientCert
}
