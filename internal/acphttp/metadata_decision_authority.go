package acphttp

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/google/uuid"
)

const MetadataDecisionAuthorityPath = "/internal/v1/metadata-decision-authority/"

type MetadataDecisionAuthorityReader interface {
	GetMetadataDecisionAuthorityReadOnly(context.Context, string, string, string) (run.MetadataDecisionAuthority, error)
}

// NewMetadataDecisionAuthorityHandler requires a role-fenced reader and a
// dedicated TLS 1.3 listener with verified client chains and pinned roots.
// It observes Runtime state only; no ACP permission or execution grant.
func NewMetadataDecisionAuthorityHandler(reader MetadataDecisionAuthorityReader, peer, tenant string) (http.Handler, error) {
	if reader == nil || !validWorkloadIdentity(peer) || tenant == "" || len(tenant) > 128 || !utf8.ValidString(tenant) || strings.TrimSpace(tenant) != tenant || strings.ContainsAny(tenant, "\x00\r\n\t ") {
		return nil, errors.New("invalid metadata authority configuration")
	}
	v := reflect.ValueOf(reader)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		if v.IsNil() {
			return nil, errors.New("missing metadata authority reader")
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !verifyWorkloadPeer(r, peer) {
			writeError(w, http.StatusUnauthorized, "UNAUTHENTICATED")
			return
		}
		leaf := r.TLS.PeerCertificates[0]
		now := time.Now()
		clientAuth := false
		for _, usage := range leaf.ExtKeyUsage {
			clientAuth = clientAuth || usage == x509.ExtKeyUsageClientAuth
		}
		if leaf.IsCA || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || !clientAuth {
			writeError(w, http.StatusUnauthorized, "UNAUTHENTICATED")
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
			return
		}
		id := strings.TrimPrefix(r.URL.Path, MetadataDecisionAuthorityPath)
		q, err := url.ParseQuery(r.URL.RawQuery)
		canonical := func(s string) bool { u, err := uuid.Parse(s); return err == nil && u.String() == s }
		if err != nil || !strings.HasPrefix(r.URL.Path, MetadataDecisionAuthorityPath) || r.URL.RawPath != "" || r.URL.ForceQuery || len(q) != 1 || len(q["invocation_id"]) != 1 || !canonical(id) || !canonical(q.Get("invocation_id")) || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			writeError(w, http.StatusBadRequest, "INVALID_REQUEST")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		a, err := reader.GetMetadataDecisionAuthorityReadOnly(ctx, tenant, id, q.Get("invocation_id"))
		switch {
		case ctx.Err() != nil:
			writeError(w, http.StatusServiceUnavailable, "METADATA_AUTHORITY_UNAVAILABLE")
		case errors.Is(err, run.ErrDecisionPreparationDenied):
			writeError(w, http.StatusForbidden, "METADATA_AUTHORITY_DENIED")
		case err != nil || a.Validate() != nil || a.TenantID != tenant || a.RunID != id || a.InvocationID != q.Get("invocation_id"):
			writeError(w, http.StatusServiceUnavailable, "METADATA_AUTHORITY_UNAVAILABLE")
		default:
			writeJSON(w, http.StatusOK, a)
		}
	}), nil
}
