package guard

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/executionsafety"
	"github.com/avaargsh/agent-runtime/internal/run"
)

func testReceipt() run.DecisionContinuationReceipt {
	a := run.DecisionAuthority{SchemaVersion: run.DecisionAuthoritySchema, TenantID: "tenant", RunID: "11111111-2222-4333-8444-555555555555",
		RunIntentID: "11111111-2222-4333-8444-555555555556", RequestDigest: "sha256:" + strings.Repeat("a", 64),
		WorkflowID:  run.ACPWorkflowPrefix + "11111111-2222-4333-8444-555555555555",
		ExecutionID: "11111111-2222-4333-8444-555555555557", AttemptID: "11111111-2222-4333-8444-555555555558",
		TurnID: "11111111-2222-4333-8444-555555555559", InvocationID: "11111111-2222-4333-8444-555555555559",
		AgentID: "agent", AgentReleaseID: "release", SessionID: "session", ProjectID: "project", SubjectID: "subject", ActorID: "subject",
		PolicyRevision: "policy", ConfigDigest: "sha256:" + strings.Repeat("a", 64), InputDigest: "sha256:" + strings.Repeat("b", 64),
		Phase: run.DecisionWaitingAuthority, Status: "RUNNING", BreakerState: "CLOSED", BreakerEpoch: 1, BreakerVersion: 1}
	b, _ := json.Marshal(struct{ TenantID, InvocationID string }{a.TenantID, a.InvocationID})
	sum := sha256.Sum256(b)
	return run.DecisionContinuationReceipt{SchemaVersion: run.DecisionContinuationSchema, Authority: a, DecisionID: "dec_" + hex.EncodeToString(sum[:]), RecordSHA256: strings.Repeat("c", 64), PlanHash: strings.Repeat("d", 64)}
}

func testProposal(t *testing.T) (run.DecisionContinuationReceipt, executionsafety.Proposal, Selection) {
	t.Helper()
	r := testReceipt()
	a := r.Authority
	sel := Selection{"plan", "step", "sre.metrics.read", "1.0.0", "payments"}
	b := Binding{AgentReleaseID: a.AgentReleaseID, ConfigDigest: a.ConfigDigest, PolicyRevision: a.PolicyRevision, ResourceRef: sel.ResourceRef,
		Policy: executionsafety.ToolPolicy{CapabilityID: sel.CapabilityID, CapabilityVersion: sel.CapabilityVersion, PolicyDigest: "sha256:" + strings.Repeat("f", 64), EffectClass: executionsafety.EffectReadOnly, Idempotent: true}}
	p, key, err := b.Proposal(r, sel)
	if err != nil {
		t.Fatal(err)
	}
	p, err = p.Prepare(1, true)
	if err != nil {
		t.Fatal(err)
	}
	p, err = p.AuthorizeCommit(executionsafety.CommitConditions{CurrentIntentRevision: 1, IntentComplete: true, CapabilityAllowed: true, RuntimeAdmissionAllowed: true, GuardSubmissionKey: key, ActionRequestDigest: p.ActionRequestDigest})
	if err != nil {
		t.Fatal(err)
	}
	return r, p, sel
}

func guardTLSFixture(t *testing.T, h http.Handler) (*httptest.Server, *x509.CertPool, tls.Certificate) {
	t.Helper()
	now := time.Now()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	issue := func(serial int64, peer string, usage x509.ExtKeyUsage) tls.Certificate {
		t.Helper()
		p, k, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		u, e := url.Parse(peer)
		if e != nil {
			t.Fatal(e)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, URIs: []*url.URL{u}}
		if usage == x509.ExtKeyUsageServerAuth {
			leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		der, e := x509.CreateCertificate(rand.Reader, leaf, ca, p, key)
		if e != nil {
			t.Fatal(e)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	}
	s := httptest.NewUnstartedServer(h)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{issue(2, "spiffe://example.org/guard-admission", x509.ExtKeyUsageServerAuth)}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s, roots, issue(3, "spiffe://example.org/runtime", x509.ExtKeyUsageClientAuth)
}

func TestAuthenticatedAdmissionClientExactBytesAndLostACK(t *testing.T) {
	receipt, p, selection := testProposal(t)
	want := `{"schema_version":"action-submission.v1","run_id":"` + receipt.Authority.RunID + `","decision_id":"` + receipt.DecisionID + `","plan_id":"plan","plan_hash":"` + receipt.PlanHash + `","step_id":"step","capability":{"id":"sre.metrics.read","version":"1.0.0"},"resource_ref":"payments","arguments":{}}`
	hash := sha256.Sum256([]byte("engageguard/submission-bytes/v1\x00" + want))
	if p.ActionRequestDigest != "sha256:"+hex.EncodeToString(hash[:]) {
		t.Fatal("wire digest mismatch")
	}
	const operation = "11111111-2222-4333-8444-555555555551"
	var requests atomic.Int64
	var mode atomic.Int64
	s, roots, cert := guardTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := requests.Add(1)
		raw, err := io.ReadAll(r.Body)
		if err != nil || string(raw) != want || r.Method != "POST" || r.URL.Path != "/v1/action-submissions" || r.Header.Get("Idempotency-Key") != p.GuardSubmissionKey || r.TLS == nil || len(r.TLS.PeerCertificates) != 1 {
			t.Error("unexpected authenticated wire")
			w.WriteHeader(400)
			return
		}
		if n == 1 {
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		switch mode.Load() {
		case 1:
			w.WriteHeader(403)
		case 2:
			w.Header().Set("Location", safelyUnreachable)
			w.WriteHeader(307)
		case 3:
			io.WriteString(w, `{"operation_id":"`+operation+`","status":"ACCEPTED","status":"ACCEPTED"}`)
		case 4:
			io.WriteString(w, `{"operation_id":"`+operation+`","status":"PERMITTED"}`)
		default:
			io.WriteString(w, `{"operation_id":"`+operation+`","status":"ACCEPTED"}`)
		}
	}))
	c, err := NewClient(s.URL, "spiffe://example.org/guard-admission", roots, cert)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.submit(context.Background(), receipt, p, selection); !errors.Is(err, ErrUnknown) || requests.Load() != 1 {
		t.Fatalf("lost ACK automatically replayed %d %v", requests.Load(), err)
	}
	link, err := c.submit(context.Background(), receipt, p, selection)
	if err != nil || link.OperationID != operation || link.ProposalID != p.ID || link.ActionRequestDigest != p.ActionRequestDigest || requests.Load() != 2 {
		t.Fatalf("exact replay %+v %d %v", link, requests.Load(), err)
	}
	for _, m := range []int64{1, 2, 3, 4} {
		mode.Store(m)
		if _, err := c.submit(context.Background(), receipt, p, selection); err == nil {
			t.Fatalf("invalid response mode %d", m)
		}
	}
	n := requests.Load()
	changed := selection
	changed.StepID = "other"
	if _, err := c.submit(context.Background(), receipt, p, changed); !errors.Is(err, ErrDenied) || requests.Load() != n {
		t.Fatal("changed selector reached Guard")
	}
	wrong, err := NewClient(s.URL, "spiffe://example.org/another-guard", roots, cert)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.submit(context.Background(), receipt, p, selection); err == nil || requests.Load() != n {
		t.Fatal("wrong peer reached Guard")
	}
}

const safelyUnreachable = "https://127.0.0.1:1/never"
