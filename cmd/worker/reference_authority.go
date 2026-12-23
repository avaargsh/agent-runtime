package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"

	"github.com/avaargsh/agent-runtime/internal/decision"
	"github.com/avaargsh/agent-runtime/internal/executionsafety"
	"github.com/avaargsh/agent-runtime/internal/guard"
	"github.com/avaargsh/agent-runtime/internal/startdispatch"
)

var errReferenceAuthority = errors.New("invalid isolated reference authority configuration")
var sha256Ref = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
var scopeRef = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

type endpointConfig struct {
	Origin   string `json:"origin"`
	Peer     string `json:"peer"`
	CAFile   string `json:"ca_file"`
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
}
type metricsBindingConfig struct {
	AgentReleaseID    string `json:"agent_release_id"`
	ConfigDigest      string `json:"config_digest"`
	PolicyRevision    string `json:"policy_revision"`
	ResourceRef       string `json:"resource_ref"`
	PolicyDigest      string `json:"policy_digest"`
	ApprovalPolicyRef string `json:"approval_policy_ref"`
}
type referenceAuthorityConfig struct {
	Schema   string                `json:"schema"`
	Decision endpointConfig        `json:"decision"`
	Guard    *endpointConfig       `json:"guard,omitempty"`
	Metrics  *metricsBindingConfig `json:"metrics,omitempty"`
}
type referenceAuthority struct {
	Decision *decision.ContinuationClient
	Guard    *guard.Client
	Binding  guard.Binding
}

// Only an explicit private operator config in isolated reference mode can
// install these clients. No task, plugin or workflow payload controls them.
func loadReferenceAuthority(reference bool, path string) (referenceAuthority, error) {
	var empty referenceAuthority
	if path == "" {
		return empty, nil
	}
	if !reference {
		return empty, errReferenceAuthority
	}
	raw, err := readLocalAuthorityFile(path, true, 64*1024)
	if err != nil {
		return empty, errReferenceAuthority
	}
	var cfg referenceAuthorityConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&cfg) != nil || dec.Decode(new(any)) != io.EOF || cfg.Schema != "runtime.reference-authority.v1" || (cfg.Guard == nil) != (cfg.Metrics == nil) {
		return empty, errReferenceAuthority
	}
	decisionRoots, decisionCert, err := localTLS(cfg.Decision)
	if err != nil {
		return empty, errReferenceAuthority
	}
	d, err := decision.NewContinuationClient(cfg.Decision.Origin, cfg.Decision.Peer, decisionRoots, decisionCert)
	if err != nil {
		return empty, errReferenceAuthority
	}
	result := referenceAuthority{Decision: d}
	if cfg.Guard == nil {
		return result, nil
	}
	m := cfg.Metrics
	if !scopeRef.MatchString(m.AgentReleaseID) || !scopeRef.MatchString(m.PolicyRevision) || !scopeRef.MatchString(m.ResourceRef) ||
		!sha256Ref.MatchString(m.ConfigDigest) || !sha256Ref.MatchString(m.PolicyDigest) || cfg.Guard.Origin == cfg.Decision.Origin || cfg.Guard.Peer == cfg.Decision.Peer {
		return empty, errReferenceAuthority
	}
	policy := executionsafety.ToolPolicy{CapabilityID: "sre.metrics.read", CapabilityVersion: "1.0.0", PolicyDigest: m.PolicyDigest, EffectClass: executionsafety.EffectReadOnly, Idempotent: true, RequiresApproval: true, ApprovalPolicyRef: m.ApprovalPolicyRef}
	if policy.Validate() != nil {
		return empty, errReferenceAuthority
	}
	gr, gc, err := localTLS(*cfg.Guard)
	if err != nil || bytes.Equal(gc.Certificate[0], decisionCert.Certificate[0]) {
		return empty, errReferenceAuthority
	}
	g, err := guard.NewClient(cfg.Guard.Origin, cfg.Guard.Peer, gr, gc)
	if err != nil {
		return empty, errReferenceAuthority
	}
	result.Guard = g
	result.Binding = guard.Binding{AgentReleaseID: m.AgentReleaseID, ConfigDigest: m.ConfigDigest, PolicyRevision: m.PolicyRevision, ResourceRef: m.ResourceRef, Policy: policy}
	return result, nil
}

func localTLS(c endpointConfig) (*x509.CertPool, tls.Certificate, error) {
	var empty tls.Certificate
	origin, err := url.Parse(c.Origin)
	if err != nil || origin.Scheme != "https" || !startdispatch.LocalReferenceAddress(origin.Host) {
		return nil, empty, errReferenceAuthority
	}
	ca, err := readLocalAuthorityFile(c.CAFile, false, 64*1024)
	if err != nil {
		return nil, empty, errReferenceAuthority
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, empty, errReferenceAuthority
	}
	cert, err := readLocalAuthorityFile(c.CertFile, false, 64*1024)
	if err != nil {
		return nil, empty, errReferenceAuthority
	}
	key, err := readLocalAuthorityFile(c.KeyFile, true, 64*1024)
	if err != nil {
		return nil, empty, errReferenceAuthority
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil || len(pair.Certificate) == 0 {
		return nil, empty, errReferenceAuthority
	}
	return roots, pair, nil
}

func readLocalAuthorityFile(path string, private bool, max int64) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errReferenceAuthority
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > max ||
		(private && before.Mode().Perm()&0077 != 0) {
		return nil, errReferenceAuthority
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errReferenceAuthority
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) || !after.Mode().IsRegular() ||
		(private && after.Mode().Perm()&0077 != 0) {
		return nil, errReferenceAuthority
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || len(b) == 0 || int64(len(b)) > max {
		return nil, errReferenceAuthority
	}
	return b, nil
}
