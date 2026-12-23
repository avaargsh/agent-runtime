package acphttp

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/google/uuid"
)

const ReferenceStartPath = "/internal/v2/run-intents:start-sre-reference"
const LifecycleInspectPath = lifecycleInspectPath

type ReferenceStarter func(context.Context, run.AcceptedDecisionRef) (string, error)

// NewReferenceStartHandler is opt-in, scope-limited, and never mounted by
// the ordinary admission handler. Current ACP user authorization must be
// revalidated by the trusted caller before each request. The only permitted
// operation is one reference-only SRE preparation Workflow.
func NewReferenceStartHandler(store Store, peer, tenant string, start ReferenceStarter) (http.Handler, error) {
	if store == nil || !validWorkloadIdentity(peer) || tenant == "" || len(tenant) > 255 || strings.TrimSpace(tenant) != tenant || !utf8.ValidString(tenant) ||
		strings.ContainsAny(tenant, "\x00\r\n\t") || start == nil {
		return nil, errors.New("invalid local reference start configuration")
	}
	if _, ok := store.(principalInspectionStore); !ok {
		return nil, errors.New("Runtime reference start store unavailable")
	}
	h := &handler{store: store, identity: peer, referenceTenant: tenant, referenceStarter: start}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.verifyPeer(r) {
			writeError(w, http.StatusUnauthorized, "UNAUTHENTICATED")
			return
		}
		now := time.Now()
		leaf := r.TLS.PeerCertificates[0]
		if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
			writeError(w, http.StatusUnauthorized, "UNAUTHENTICATED")
			return
		}
		if r.URL.Path != ReferenceStartPath {
			writeError(w, http.StatusNotFound, "NOT_FOUND")
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
			return
		}
		if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
			writeError(w, http.StatusBadRequest, "INVALID_REQUEST")
			return
		}
		h.handleEnvelope(w, r, true, true)
	}), nil
}

func (h *handler) startReference(w http.ResponseWriter, r *http.Request, command run.IntentStartRequest, principal run.PrincipalSnapshot) {
	if h.referenceStarter == nil || command.TenantID != h.referenceTenant {
		writeError(w, http.StatusForbidden, "REFERENCE_DENIED")
		return
	}
	if _, err := run.DigestSREDecisionInput(command.Input); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_SRE_INPUT")
		return
	}
	reader, ok := h.store.(principalInspectionStore)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
		return
	}
	receipt, err := reader.LookupIntentWithPrincipal(r.Context(), command, principal)
	if errors.Is(err, run.ErrIntentNotFound) {
		writeError(w, http.StatusConflict, "INTENT_NOT_CONFIRMED")
		return
	}
	if err != nil {
		writeStoreError(w, err)
		return
	}
	ref := run.AcceptedDecisionRef{TenantID: receipt.TenantID, RunIntentID: receipt.RunIntentID, RequestDigest: receipt.RequestDigest, RunID: receipt.RunID, WorkflowID: receipt.WorkflowID}
	if receipt.Created || ref.Validate() != nil || ref.TenantID != command.TenantID || ref.RunIntentID != command.RunIntentID || ref.RequestDigest != command.RequestDigest {
		writeError(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
		return
	}
	execution, err := h.referenceStarter(r.Context(), ref)
	if errors.Is(err, run.ErrDecisionPreparationDenied) {
		writeError(w, http.StatusForbidden, "REFERENCE_DENIED")
		return
	}
	id, parseErr := uuid.Parse(execution)
	if err != nil || parseErr != nil || id == uuid.Nil || id.String() != execution {
		writeError(w, http.StatusServiceUnavailable, "START_UNCONFIRMED")
		return
	}
	result := foundResponse(receipt)
	result["status"] = "STARTED"
	result["execution_id"] = execution
	writeJSON(w, http.StatusOK, result)
}
