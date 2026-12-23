// Package acphttp exposes the trusted Control Plane to Runtime RunIntent
// acceptance boundary. Client authentication must be enforced by verified
// mutual TLS; an HTTP forwarded identity is never accepted as authority.
package acphttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/avaargsh/agent-runtime/internal/run"
)

const (
	maxBodyBytes  = 256*1024 + 4096
	acceptPath    = "/internal/v1/run-intents:accept"
	acceptPathV2  = "/internal/v2/run-intents:accept"
	inspectPathV2 = "/internal/v2/run-intents:inspect"
	inspectPath   = "/internal/v1/run-intents/"
)

type Store interface {
	AcceptIntent(context.Context, run.IntentStartRequest) (run.IntentReceipt, error)
	LookupIntent(context.Context, string, string, string) (run.IntentReceipt, error)
}

type handler struct {
	store            Store
	identity         string
	lifecycleTenant  string
	referenceTenant  string
	referenceStarter ReferenceStarter
}

// NewHandler refuses to expose a privileged Run creation endpoint without
// an exact trusted SPIFFE workload identity and a durable Store.
func NewHandler(store Store, expectedSPIFFEID string) (http.Handler, error) {
	if store == nil || !validWorkloadIdentity(expectedSPIFFEID) {
		return nil, errors.New("invalid ACP trust configuration")
	}
	h := &handler{store: store, identity: expectedSPIFFEID}
	return http.HandlerFunc(h.serve), nil
}

func validWorkloadIdentity(identity string) bool {
	u, err := url.Parse(identity)
	return err == nil && u.Scheme == "spiffe" && u.Host != "" &&
		u.Port() == "" && u.Path != "" && u.Path != "/" && u.User == nil && u.Opaque == "" && u.RawPath == "" &&
		u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.String() == identity
}

// verifyPeer trusts only a peer in the transport's verified certificate
// chains. This does not itself verify certificates: the TLS server must use
// tls.RequireAndVerifyClientCert with a configured ClientCAs trust store.
func (h *handler) verifyPeer(r *http.Request) bool {
	return verifyWorkloadPeer(r, h.identity)
}

func verifyWorkloadPeer(r *http.Request, expectedIdentity string) bool {
	if r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.Version < tls.VersionTLS13 ||
		len(r.TLS.PeerCertificates) == 0 ||
		len(r.TLS.VerifiedChains) == 0 {
		return false
	}
	leaf := r.TLS.PeerCertificates[0]
	if leaf == nil || len(leaf.URIs) != 1 || leaf.URIs[0] == nil {
		return false
	}
	verified := false
	for _, chain := range r.TLS.VerifiedChains {
		if len(chain) == 0 {
			continue
		}
		c := chain[0]
		if c != nil && (c == leaf || (len(c.Raw) > 0 && bytes.Equal(c.Raw, leaf.Raw))) {
			verified = true
			break
		}
	}
	if !verified {
		return false
	}
	return leaf.URIs[0].String() == expectedIdentity
}

func (h *handler) serve(w http.ResponseWriter, r *http.Request) {
	if !h.verifyPeer(r) {
		writeError(w, http.StatusUnauthorized, "UNAUTHENTICATED")
		return
	}
	if r.URL.Path == acceptPath || r.URL.Path == acceptPathV2 || r.URL.Path == inspectPathV2 {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
			return
		}
		h.handleEnvelope(w, r, r.URL.Path != acceptPath, r.URL.Path == inspectPathV2)
		return
	}
	if strings.HasPrefix(r.URL.Path, inspectPath) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
			return
		}
		h.inspect(w, r)
		return
	}
	writeError(w, http.StatusNotFound, "NOT_FOUND")
}

type requestWire struct {
	TenantID       string          `json:"tenant_id"`
	RunIntentID    string          `json:"run_intent_id"`
	RequestDigest  string          `json:"request_digest"`
	AgentID        string          `json:"agent_id"`
	AgentReleaseID string          `json:"agent_release_id"`
	SessionID      string          `json:"session_id"`
	Input          json.RawMessage `json:"input"`
	Principal      *principalWire  `json:"principal_context,omitempty"`
}

type principalWire struct {
	Version        string `json:"version"`
	ProjectID      string `json:"project_id"`
	SubjectID      string `json:"subject_id"`
	ActorID        string `json:"actor_id"`
	PolicyRevision string `json:"policy_revision"`
	ConfigDigest   string `json:"config_digest"`
}

type principalStore interface {
	AcceptIntentWithPrincipal(context.Context, run.IntentStartRequest, run.PrincipalSnapshot) (run.IntentReceipt, error)
}

type principalInspectionStore interface {
	LookupIntentWithPrincipal(context.Context, run.IntentStartRequest, run.PrincipalSnapshot) (run.IntentReceipt, error)
}

func (h *handler) handleEnvelope(w http.ResponseWriter, r *http.Request, withPrincipal, readOnly bool) {
	if readOnly && r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST")
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) ||
		validateUniqueJSON(raw) != nil || validateExactEnvelope(raw, withPrincipal) != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST")
		return
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var wire requestWire
	if err := decoder.Decode(&wire); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST")
		return
	}
	if _, err := decoder.Token(); err != io.EOF {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST")
		return
	}
	command := run.IntentStartRequest{
		TenantID: wire.TenantID, RunIntentID: wire.RunIntentID,
		RequestDigest: wire.RequestDigest, AgentID: wire.AgentID,
		AgentReleaseID: wire.AgentReleaseID, SessionID: wire.SessionID,
		Input: wire.Input,
	}
	if err := command.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST")
		return
	}
	var receipt run.IntentReceipt
	if withPrincipal {
		// Only the verified mTLS allowlisted service can assert initiating
		// subject/actor/policy. Never accept an issuer supplied in JSON.
		if wire.Principal == nil {
			writeError(w, http.StatusServiceUnavailable, "PRINCIPAL_STORE_UNAVAILABLE")
			return
		}
		snapshot := run.PrincipalSnapshot{
			Version: wire.Principal.Version, IssuerSPIFFEID: h.identity,
			ProjectID: wire.Principal.ProjectID, SubjectID: wire.Principal.SubjectID,
			ActorID: wire.Principal.ActorID, PolicyRevision: wire.Principal.PolicyRevision,
			ConfigDigest: wire.Principal.ConfigDigest,
		}
		if err := snapshot.Validate(); err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_REQUEST")
			return
		}
		if readOnly && r.URL.Path == ReferenceStartPath {
			h.startReference(w, r, command, snapshot)
			return
		}
		if readOnly && r.URL.Path == lifecycleInspectPath {
			h.inspectLifecycle(w, r, command, snapshot)
			return
		}
		if readOnly {
			reader, ok := h.store.(principalInspectionStore)
			if !ok {
				writeError(w, http.StatusServiceUnavailable, "PRINCIPAL_STORE_UNAVAILABLE")
				return
			}
			receipt, err = reader.LookupIntentWithPrincipal(r.Context(), command, snapshot)
			if errors.Is(err, run.ErrIntentNotFound) {
				writeJSON(w, http.StatusOK, map[string]string{"status": "ABSENT_UNCERTAIN"})
				return
			}
			if err == nil && receipt.Created {
				writeError(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
				return
			}
		} else {
			writer, ok := h.store.(principalStore)
			if !ok {
				writeError(w, http.StatusServiceUnavailable, "PRINCIPAL_STORE_UNAVAILABLE")
				return
			}
			receipt, err = writer.AcceptIntentWithPrincipal(r.Context(), command, snapshot)
		}
	} else {
		// v1 is retained for read-only/legacy integration compatibility.
		// Its Runs have no trusted principal and are not Start-eligible.
		receipt, err = h.store.AcceptIntent(r.Context(), command)
	}
	if err != nil {
		writeStoreError(w, err)
		return
	}
	status := http.StatusOK
	if receipt.Created {
		status = http.StatusCreated
	}
	writeJSON(w, status, foundResponse(receipt))
}

func (h *handler) inspect(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, inspectPath)
	queries, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(queries) != 2 ||
		len(queries["tenant_id"]) != 1 || len(queries["request_digest"]) != 1 {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST")
		return
	}
	tenant := queries.Get("tenant_id")
	digest := queries.Get("request_digest")
	command := run.IntentStartRequest{
		TenantID: tenant, RunIntentID: id, RequestDigest: digest,
	}
	if err := command.ValidateLookup(); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST")
		return
	}
	receipt, err := h.store.LookupIntent(r.Context(), tenant, id, digest)
	if errors.Is(err, run.ErrIntentNotFound) {
		// No durable final-absence barrier has been proven; 404 would be
		// misinterpreted by clients as final absent and can cause duplicate Run.
		writeJSON(w, http.StatusOK, map[string]string{"status": "ABSENT_UNCERTAIN"})
		return
	}
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, foundResponse(receipt))
}

func foundResponse(r run.IntentReceipt) map[string]any {
	return map[string]any{
		"status": "FOUND", "tenant_id": r.TenantID,
		"run_intent_id": r.RunIntentID, "request_digest": r.RequestDigest,
		"run_id": r.RunID, "workflow_id": r.WorkflowID, "created": r.Created,
	}
}
func writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, run.ErrInvalidRequest):
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST")
	case errors.Is(err, run.ErrIdempotencyConflict):
		writeError(w, http.StatusConflict, "INTENT_CONFLICT")
	default:
		writeError(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
	}
}
func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}
func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// validateUniqueJSON rejects unknown JSON shape ambiguity even inside input.
// Depth is bounded independently of the overall body-size guard.
func validateUniqueJSON(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 64 {
			return errors.New("JSON nesting limit exceeded")
		}
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		open, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch open {
		case '{':
			seen := make(map[string]struct{})
			for decoder.More() {
				token, err := decoder.Token()
				if err != nil {
					return err
				}
				key, ok := token.(string)
				if !ok {
					return errors.New("invalid JSON key")
				}
				if _, exists := seen[key]; exists {
					return errors.New("duplicate JSON key")
				}
				seen[key] = struct{}{}
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil {
				return err
			}
			if end != json.Delim('}') {
				return errors.New("invalid JSON end")
			}
		case '[':
			for decoder.More() {
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil {
				return err
			}
			if end != json.Delim(']') {
				return errors.New("invalid array end")
			}
		default:
			return errors.New("unexpected JSON delimiter")
		}
		return nil
	}
	if err := walk(0); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}

// validateExactEnvelope rejects Go encoding/json's permissive case-folded
// struct field aliases and all missing required fields. A present "input"
// must be an object; omission is not silently rewritten as empty input.
func validateExactEnvelope(raw []byte, withPrincipal bool) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return errors.New("invalid ACP request envelope")
	}
	required := []string{
		"tenant_id", "run_intent_id", "request_digest",
		"agent_id", "agent_release_id", "session_id", "input",
	}
	if withPrincipal {
		required = append(required, "principal_context")
	}
	if len(fields) != len(required) {
		return errors.New("unexpected or missing ACP request field")
	}
	for _, key := range required {
		if _, ok := fields[key]; !ok {
			return errors.New("missing exact ACP request field")
		}
	}
	if withPrincipal {
		var principal map[string]json.RawMessage
		if err := json.Unmarshal(fields["principal_context"], &principal); err != nil || principal == nil {
			return errors.New("invalid ACP principal context")
		}
		principalFields := [...]string{
			"version", "project_id", "subject_id", "actor_id",
			"policy_revision", "config_digest",
		}
		if len(principal) != len(principalFields) {
			return errors.New("unexpected ACP principal context field")
		}
		for _, key := range principalFields {
			if _, ok := principal[key]; !ok {
				return errors.New("missing exact ACP principal context field")
			}
		}
	}
	return nil
}
