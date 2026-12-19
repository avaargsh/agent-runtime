package acphttp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/run"
)

type metadataAuthorityReaderFixture struct {
	a     run.MetadataDecisionAuthority
	calls atomic.Int64
}

func (f *metadataAuthorityReaderFixture) GetMetadataDecisionAuthorityReadOnly(_ context.Context, tenant, id, invocation string) (run.MetadataDecisionAuthority, error) {
	f.calls.Add(1)
	if tenant != f.a.TenantID || id != f.a.RunID || invocation != f.a.InvocationID {
		return run.MetadataDecisionAuthority{}, run.ErrDecisionPreparationDenied
	}
	return f.a, nil
}
func TestMetadataAuthorityTLSBoundary(t *testing.T) {
	const peer = "spiffe://example.org/decision/metadata"
	const id = "11111111-1111-4111-8111-111111111111"
	const turn = "22222222-2222-4222-8222-222222222222"
	digest := "sha256:" + strings.Repeat("a", 64)
	f := &metadataAuthorityReaderFixture{a: run.MetadataDecisionAuthority{SchemaVersion: run.MetadataDecisionAuthoritySchema, TenantID: "tenant-1", RunID: id, RunIntentID: id, WorkflowID: run.ACPWorkflowPrefix + id, RequestDigest: digest, ExecutionID: turn, AttemptID: turn, TurnID: turn, InvocationID: turn, AgentID: "agent-1", AgentReleaseID: "release-1", SessionID: "session-1", ProjectID: "project-1", SubjectID: "subject-1", ActorID: "subject-1", PolicyRevision: "policy-1", ConfigDigest: digest, InputDigest: digest, Phase: run.DecisionWaitingAuthority, Status: "RUNNING", BreakerState: "CLOSED", BreakerEpoch: 1, BreakerVersion: 1}}
	if _, err := NewMetadataDecisionAuthorityHandler((*metadataAuthorityReaderFixture)(nil), peer, "tenant-1"); err == nil {
		t.Fatal("typed nil reader accepted")
	}
	h, err := NewMetadataDecisionAuthorityHandler(f, peer, "tenant-1")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	serial := int64(2)
	makeCert := func(ids ...string) tls.Certificate {
		t.Helper()
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		serial++
		for _, id := range ids {
			u, err := url.Parse(id)
			if err != nil {
				t.Fatal(err)
			}
			leaf.URIs = append(leaf.URIs, u)
		}
		b, err := x509.CreateCertificate(rand.Reader, leaf, ca, &k.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{b, der}, PrivateKey: k}
	}
	server := httptest.NewUnstartedServer(h)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	defer server.Close()
	serverRoots := x509.NewCertPool()
	serverRoots.AddCert(server.Certificate())
	client := func(certs ...tls.Certificate) *http.Client {
		c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: serverRoots, Certificates: certs}}}
		t.Cleanup(c.CloseIdleConnections)
		return c
	}
	good := client(makeCert(peer))
	target := MetadataDecisionAuthorityPath + id + "?invocation_id=" + turn
	call := func(c *http.Client, method, path string) (int, []byte, error) {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+path, nil)
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("X-Tenant-ID", "other")
		req.Header.Set("X-Forwarded-Client-Cert", peer)
		res, err := c.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		if res.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("cacheable authority")
		}
		return res.StatusCode, b, err
	}
	code, body, err := call(good, http.MethodGet, target)
	var got run.MetadataDecisionAuthority
	if err != nil || code != 200 || json.Unmarshal(body, &got) != nil || got != f.a {
		t.Fatalf("valid mTLS read: %d %s %v", code, body, err)
	}
	for _, tc := range []struct {
		name         string
		c            *http.Client
		method, path string
		status       int
	}{{"wrong peer", client(makeCert("spiffe://example.org/other")), "GET", target, 401}, {"multiple identities", client(makeCert(peer, "spiffe://example.org/other")), "GET", target, 401}, {"post", good, "POST", target, 405}, {"tenant selector", good, "GET", target + "&tenant_id=other", 400}, {"duplicate selector", good, "GET", target + "&invocation_id=" + turn, 400}, {"SRE path", good, "GET", "/internal/v1/decision-authority/" + id + "?invocation_id=" + turn, 400}} {
		t.Run(tc.name, func(t *testing.T) {
			before := f.calls.Load()
			code, _, err := call(tc.c, tc.method, tc.path)
			if err != nil || code != tc.status || before != f.calls.Load() {
				t.Fatalf("unexpected boundary: %d %v", code, err)
			}
		})
	}
	if _, _, err := call(client(), "GET", target); err == nil {
		t.Fatal("missing certificate accepted")
	}
	code, _, err = call(good, "GET", MetadataDecisionAuthorityPath+turn+"?invocation_id="+turn)
	if err != nil || code != 403 {
		t.Fatalf("wrong Run: %d %v", code, err)
	}
}
