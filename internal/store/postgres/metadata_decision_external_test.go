package postgres_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/acphttp"
	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
)

const metadataDecisionConsumerCommit = "90930f0b8ce4cf910733dfdf11b1771da595f675"

// The Runtime test owns synthetic Run/Checkpoint data and the real SELECT-only
// PostgreSQL login. The separately checked-out Decision module owns its client.
// No copied transport, fabricated response, production credential or Permit.
func metadataExternalDecisionProbe(t *testing.T, directory string, reader *postgres.Store, expected run.MetadataDecisionAuthority) func(string) {
	t.Helper()
	rev := exec.Command("git", "-C", directory, "rev-parse", "HEAD")
	if out, err := rev.Output(); err != nil || strings.TrimSpace(string(out)) != metadataDecisionConsumerCommit {
		t.Fatal("external Decision checkout is not the pinned commit")
	}
	dirty := exec.Command("git", "-C", directory, "status", "--porcelain", "--untracked-files=all")
	if out, err := dirty.Output(); err != nil || len(out) != 0 {
		t.Fatal("external Decision checkout is not clean")
	}
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	now := time.Now()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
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
	issue := func(id string, server bool) (tls.Certificate, []byte) {
		t.Helper()
		p, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(id)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{u}}
		serial++
		if server {
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		b, err := x509.CreateCertificate(rand.Reader, leaf, ca, p, key)
		if err != nil {
			t.Fatal(err)
		}
		pk, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{b, der}, PrivateKey: k}, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})
	}
	const peer = "spiffe://example.org/decision/metadata"
	h, err := acphttp.NewMetadataDecisionAuthorityHandler(reader, peer, expected.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	serverCert, _ := issue("spiffe://example.org/runtime/metadata", true)
	s := httptest.NewUnstartedServer(h)
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, Certificates: []tls.Certificate{serverCert}}
	s.StartTLS()
	t.Cleanup(s.Close)
	clientCert, clientKey := issue(peer, false)
	raw, err := json.Marshal(expected)
	if err != nil {
		t.Fatal(err)
	}
	env := []string{
		"DECISION_METADATA_EXTERNAL=1",
		"DECISION_METADATA_ORIGIN=" + s.URL,
		"DECISION_METADATA_CA=" + write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		"DECISION_METADATA_CERT=" + write("client.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientCert.Certificate[0]})),
		"DECISION_METADATA_KEY=" + write("client-key.pem", clientKey),
		"DECISION_METADATA_EXPECTED=" + write("expected.json", raw),
	}
	// Do not pass Runtime database credentials or CI tokens to the consumer.
	for _, name := range []string{"PATH", "HOME", "TMPDIR", "GOTOOLCHAIN", "GOROOT", "GOPATH", "GOCACHE", "GOMODCACHE", "GOPROXY", "GOSUMDB", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if value, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+value)
		}
	}
	return func(phase string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "go", "test", "-mod=readonly", "-race", "-count=1", "-v", "-run", "^TestExternalMetadataRuntimeObservation$", "./internal/decision")
		cmd.Dir = directory
		cmd.Env = append(append([]string{}, env...), "DECISION_METADATA_PHASE="+phase)
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestExternalMetadataRuntimeObservation ") || !strings.Contains(string(out), "verified actual Runtime metadata client phase: "+phase) {
			t.Fatalf("external Decision phase %s failed: %v\n%s", phase, err, out)
		}
		t.Log("pinned external Decision passed phase: " + phase)
	}
}
