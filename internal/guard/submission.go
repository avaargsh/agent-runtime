// Package guard is the Runtime-owned admission client. An ACCEPTED response
// links a Guard intent; it is never a Permit or an execution result.
package guard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/avaargsh/agent-runtime/internal/executionsafety"
	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/google/uuid"
)

var (
	ErrDenied  = errors.New("Guard admission denied")
	ErrUnknown = errors.New("Guard admission outcome unavailable; reconcile exact submission")
	field      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,254}$`)
	hash       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	keyPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)
)

// Selection is a reference to an exact read-only Decision step. Only the
// trusted Runtime caller chooses a step from the accepted decision; Guard
// independently resolves the current plan, tool binding and original identity.
// The first slice transports only the empty argument object.
type Selection struct {
	PlanID            string
	StepID            string
	CapabilityID      string
	CapabilityVersion string
	ResourceRef       string
}

type capability struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

type submission struct {
	SchemaVersion string          `json:"schema_version"`
	RunID         string          `json:"run_id"`
	DecisionID    string          `json:"decision_id"`
	PlanID        string          `json:"plan_id"`
	PlanHash      string          `json:"plan_hash"`
	StepID        string          `json:"step_id"`
	Capability    capability      `json:"capability"`
	ResourceRef   string          `json:"resource_ref"`
	Arguments     json.RawMessage `json:"arguments"`
}

func Digest(receipt run.DecisionContinuationReceipt, selection Selection) (string, string, error) {
	body, err := marshalSubmission(receipt, selection)
	if err != nil {
		return "", "", err
	}
	return digest(append([]byte("engageguard/submission-bytes/v1\x00"), body...)), digest([]byte("{}")), nil
}

func digest(raw []byte) string {
	h := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(h[:])
}

func marshalSubmission(receipt run.DecisionContinuationReceipt, s Selection) ([]byte, error) {
	if receipt.Validate() != nil || !hash.MatchString(receipt.PlanHash) || s.CapabilityID != "sre.metrics.read" || s.CapabilityVersion != "1.0.0" {
		return nil, ErrDenied
	}
	for _, v := range []string{s.PlanID, s.StepID, s.CapabilityID, s.CapabilityVersion, s.ResourceRef} {
		if !field.MatchString(v) {
			return nil, ErrDenied
		}
	}
	return json.Marshal(submission{"action-submission.v1", receipt.Authority.RunID, receipt.DecisionID,
		s.PlanID, receipt.PlanHash, s.StepID, capability{s.CapabilityID, s.CapabilityVersion}, s.ResourceRef, json.RawMessage("{}")})
}

// Client pins the authenticated Guard deployment. No redirects, environment
// proxy, arbitrary request endpoint, or generic transport injection.
type Client struct {
	origin string
	http   *http.Client
}

func NewClient(origin, peer string, roots *x509.CertPool, cert tls.Certificate) (*Client, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" ||
		u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.String() != origin {
		return nil, ErrDenied
	}
	id, err := url.Parse(peer)
	if err != nil || id.Scheme != "spiffe" || id.Host == "" || id.Port() != "" || id.Path == "" || id.Path == "/" ||
		id.User != nil || id.Opaque != "" || id.RawPath != "" || id.RawQuery != "" || id.ForceQuery || id.Fragment != "" || id.String() != peer ||
		roots == nil || len(cert.Certificate) == 0 || cert.PrivateKey == nil {
		return nil, ErrDenied
	}
	tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true, TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: roots.Clone(), Certificates: []tls.Certificate{cert},
		VerifyConnection: func(s tls.ConnectionState) error {
			if s.Version != tls.VersionTLS13 || len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 {
				return ErrDenied
			}
			leaf := s.PeerCertificates[0]
			now := time.Now()
			if leaf == nil || leaf.IsCA || len(leaf.URIs) != 1 || leaf.URIs[0] == nil || leaf.URIs[0].String() != peer ||
				now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
				return ErrDenied
			}
			for _, u := range leaf.ExtKeyUsage {
				if u == x509.ExtKeyUsageServerAuth {
					return nil
				}
			}
			return ErrDenied
		},
	}}
	return &Client{origin: origin, http: &http.Client{Transport: tr, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// submit sends the exact immutable selector for an already committed Runtime
// Proposal. The ActionRequestDigest field is the pre-Guard replay fingerprint
// (domain-separated exact bytes), NOT Guard's resolved ActionRequest/Permit hash.
// The caller must recheck current authority and durable intent before each call.
func (c *Client) submit(ctx context.Context, receipt run.DecisionContinuationReceipt, proposal executionsafety.Proposal, selection Selection) (executionsafety.GuardOperationLink, error) {
	var empty executionsafety.GuardOperationLink
	body, err := marshalSubmission(receipt, selection)
	if c == nil || c.http == nil || err != nil {
		return empty, ErrDenied
	}
	wire, args, err := Digest(receipt, selection)
	if err != nil || proposal.TenantID != receipt.Authority.TenantID || proposal.RunID != receipt.Authority.RunID || proposal.TurnID != receipt.Authority.TurnID ||
		proposal.ID == "" || proposal.IntentRevision < 1 || proposal.ToolPolicy.Validate() != nil ||
		proposal.ToolPolicy.EffectClass != executionsafety.EffectReadOnly || !proposal.ToolPolicy.Idempotent ||
		proposal.ToolPolicy.CapabilityID != selection.CapabilityID || proposal.ToolPolicy.CapabilityVersion != selection.CapabilityVersion ||
		proposal.ActionRequestDigest != wire || proposal.ArgumentsDigest != args || !keyPattern.MatchString(proposal.GuardSubmissionKey) ||
		(proposal.State != executionsafety.ProposalCommitAuthorized && proposal.State != executionsafety.ProposalSubmittedToGuard) {
		return empty, ErrDenied
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.origin+"/v1/action-submissions", bytes.NewReader(body))
	if err != nil {
		return empty, ErrDenied
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", proposal.GuardSubmissionKey)
	// Do not allow Transport's automatic replay of an HTTP POST with an
	// Idempotency-Key. A later call must re-read current authorities first.
	req.GetBody = nil
	res, err := c.http.Do(req)
	if err != nil {
		return empty, ErrUnknown
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden || res.StatusCode == http.StatusConflict || res.StatusCode == http.StatusBadRequest {
		return empty, ErrDenied
	}
	if (res.StatusCode != http.StatusOK && res.StatusCode != http.StatusCreated) || res.Header.Get("Content-Type") != "application/json" ||
		res.Header.Get("Cache-Control") != "no-store" || len(res.Header.Values("Content-Encoding")) != 0 {
		return empty, ErrUnknown
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 4097))
	if err != nil || len(raw) > 4096 {
		return empty, ErrUnknown
	}
	var reply struct {
		OperationID string `json:"operation_id"`
		Status      string `json:"status"`
	}
	if json.Unmarshal(raw, &reply) != nil || reply.Status != "ACCEPTED" {
		return empty, ErrUnknown
	}
	id, err := uuid.Parse(reply.OperationID)
	canonical, marshalErr := json.Marshal(reply)
	if err != nil || id == uuid.Nil || id.String() != reply.OperationID || marshalErr != nil || !bytes.Equal(canonical, bytes.TrimSpace(raw)) ||
		(proposal.State == executionsafety.ProposalSubmittedToGuard && proposal.GuardOperationID != reply.OperationID) {
		return empty, ErrUnknown
	}
	return executionsafety.GuardOperationLink{TenantID: proposal.TenantID, ProposalID: proposal.ID, GuardSubmissionKey: proposal.GuardSubmissionKey, ActionRequestDigest: wire, OperationID: reply.OperationID}, nil
}

// Binding is a deployment-owned trusted read-only capability configuration.
// It is never accepted from an API caller, prompt, tool metadata or signal.
// The remote Guard still independently verifies the current ACP binding.
type Binding struct {
	AgentReleaseID string
	ConfigDigest   string
	PolicyRevision string
	ResourceRef    string
	Policy         executionsafety.ToolPolicy
}

// Proposal deterministically binds the first committed Decision turn and one
// exact Step to the existing Runtime Proposal ledger. This development
// slice has no confirmation path and never authorizes execution.
func (b Binding) Proposal(receipt run.DecisionContinuationReceipt, selection Selection) (executionsafety.Proposal, string, error) {
	var empty executionsafety.Proposal
	a := receipt.Authority
	if receipt.Validate() != nil || a.AgentReleaseID != b.AgentReleaseID || a.ConfigDigest != b.ConfigDigest || a.PolicyRevision != b.PolicyRevision ||
		b.ResourceRef != selection.ResourceRef || b.Policy.Validate() != nil || b.Policy.EffectClass != executionsafety.EffectReadOnly ||
		!b.Policy.Idempotent || b.Policy.RequiresConfirmation || b.Policy.CapabilityID != selection.CapabilityID ||
		b.Policy.CapabilityVersion != selection.CapabilityVersion {
		return empty, "", ErrDenied
	}
	wire, args, err := Digest(receipt, selection)
	if err != nil {
		return empty, "", err
	}
	identity := digest([]byte("runtime/decision-step/v1\x00" + a.RunID + "\x00" + a.TurnID + "\x00" + selection.StepID))
	key := "decision-step-" + identity[len("sha256:"):]
	p, err := executionsafety.NewProposal(executionsafety.ProposalInput{ID: key, TenantID: a.TenantID, RunID: a.RunID, TurnID: a.TurnID, IntentRevision: 1,
		ArgumentsDigest: args, ActionRequestDigest: wire, ToolPolicy: b.Policy})
	return p, key, err
}
