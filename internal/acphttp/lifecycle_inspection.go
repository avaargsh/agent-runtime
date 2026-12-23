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

const lifecycleInspectPath = "/internal/v2/run-intents:inspect-lifecycle"

type principalLifecycleInspectionStore interface {
	LookupIntentStatusWithPrincipal(context.Context, run.IntentStartRequest, run.PrincipalSnapshot) (run.IntentReceipt, run.Status, error)
}

// NewRunLifecycleInspectionHandler is an opt-in internal read-only adapter.
// It is not registered by NewHandler. Deployment requires an explicitly
// provisioned workload and tenant, verified mTLS, and current authorization
// at ACP before each request. An immutable principal is not a live grant.
func NewRunLifecycleInspectionHandler(store Store, peer, tenant string) (http.Handler, error) {
	if store == nil || !validWorkloadIdentity(peer) || tenant == "" ||
		len(tenant) > 255 || strings.TrimSpace(tenant) != tenant || !utf8.ValidString(tenant) ||
		strings.ContainsAny(tenant, "\x00\r\n\t") {
		return nil, errors.New("invalid Runtime lifecycle inspection configuration")
	}
	if _, ok := store.(principalLifecycleInspectionStore); !ok {
		return nil, errors.New("Runtime lifecycle inspection store unavailable")
	}
	h := &handler{store: store, identity: peer, lifecycleTenant: tenant}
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
		if r.URL.Path != lifecycleInspectPath {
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

func (h *handler) inspectLifecycle(w http.ResponseWriter, r *http.Request, command run.IntentStartRequest, principal run.PrincipalSnapshot) {
	if h.lifecycleTenant == "" || command.TenantID != h.lifecycleTenant {
		writeError(w, http.StatusForbidden, "LIFECYCLE_DENIED")
		return
	}
	reader, ok := h.store.(principalLifecycleInspectionStore)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
		return
	}
	receipt, status, err := reader.LookupIntentStatusWithPrincipal(r.Context(), command, principal)
	if errors.Is(err, run.ErrIntentNotFound) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ABSENT_UNCERTAIN"})
		return
	}
	if err != nil {
		writeStoreError(w, err)
		return
	}
	id, parseErr := uuid.Parse(receipt.RunID)
	if receipt.Created || receipt.TenantID != command.TenantID ||
		receipt.RunIntentID != command.RunIntentID || receipt.RequestDigest != command.RequestDigest ||
		parseErr != nil || id == uuid.Nil || id.String() != receipt.RunID ||
		receipt.WorkflowID != run.ACPWorkflowPrefix+receipt.RunID {
		writeError(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
		return
	}
	switch status {
	case run.StatusQueued, run.StatusRunning, run.StatusSucceeded, run.StatusFailed, run.StatusCancelled:
		result := foundResponse(receipt)
		result["run_status"] = string(status)
		if status == run.StatusSucceeded {
			if known, ok := h.store.(interface {
				LookupIntentKnownReadWithPrincipal(context.Context, run.IntentStartRequest, run.PrincipalSnapshot) (*run.KnownReadSummary, error)
			}); ok {
				fact, err := known.LookupIntentKnownReadWithPrincipal(r.Context(), command, principal)
				if err != nil || (fact != nil && !fact.Valid()) {
					writeError(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
					return
				}
				if fact != nil {
					result["known_read_result"] = fact
				}
			}
		}

		writeJSON(w, http.StatusOK, result)
	default:
		writeError(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
	}
}
