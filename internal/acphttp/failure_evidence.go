package acphttp

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/avaargsh/agent-runtime/internal/audit"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
)

const FailureEvidencePath = "/internal/v1/failure-evidence:read"
const failureEvidenceSchema = "runtime.failure-observation.v1"

var ErrFailureEvidenceAccessDenied = errors.New("failure evidence access denied")

type FailureEvidenceReader interface {
	ReadHistoricalFailureObservation(context.Context, postgres.FailureObservationRef) (postgres.HistoricalFailureObservation, error)
}

// FailureEvidenceGrant is a fresh authority decision for exactly one event.
// RevisionDigest must be a stable authority-issued revision of the effective
// grant, not a hash of request fields or historical policy identity.
type FailureEvidenceGrant struct {
	Reference      postgres.FailureObservationRef
	RevisionDigest string
	ExpiresAt      time.Time
}

// FailureEvidenceAuthority must authenticate the delegated subject credential,
// bind its audience/purpose and authenticated workload to the exact requested
// scope, and perform a fresh authoritative authorization check on EVERY call.
// It must not log the credential, rely on cached grants, or treat the request
// selector as identity. No production implementation is provided here.
type FailureEvidenceAuthority interface {
	CheckFailureEvidence(ctx context.Context, peer, delegation string, ref postgres.FailureObservationRef) (FailureEvidenceGrant, error)
}

// NewFailureEvidenceHandler is an opt-in read-only handler, not a listener.
// Deployment must supply a real current authority adapter, dedicated restricted
// reader, mandatory live database role guard and TLS 1.3 RequireAndVerifyClientCert listener. It is not mounted by
// existing Runtime servers. A second check limits stale-grant exposure but
// does not provide atomic cross-service revocation or effect reconciliation.
func NewFailureEvidenceHandler(reader FailureEvidenceReader, authority FailureEvidenceAuthority, readGuard func(context.Context) error, peer, tenant string) (http.Handler, error) {
	if missingFailureEvidenceDependency(reader) || missingFailureEvidenceDependency(authority) || readGuard == nil ||
		!validWorkloadIdentity(peer) || !failureEvidenceIdentifier(tenant, 255) {
		return nil, errors.New("invalid failure evidence trust configuration")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		if !failureEvidencePeer(r, peer) {
			writeError(w, http.StatusUnauthorized, "UNAUTHENTICATED")
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
			return
		}
		delegation, ok := failureEvidenceDelegation(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "UNAUTHENTICATED")
			return
		}
		ref, ok := readFailureEvidenceRef(w, r, tenant)
		if !ok {
			writeError(w, http.StatusBadRequest, "INVALID_REQUEST")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		before, err := authority.CheckFailureEvidence(ctx, peer, delegation, ref)
		if !acceptFailureEvidenceGrant(w, ctx, ref, before, err) {
			return
		}

		if readGuard(ctx) != nil || ctx.Err() != nil {
			writeError(w, http.StatusServiceUnavailable, "FAILURE_EVIDENCE_UNAVAILABLE")
			return
		}
		observation, err := reader.ReadHistoricalFailureObservation(ctx, ref)
		// Recheck role even for missing/denied archive reads. Do not leak
		// existence information from a read made under drifted privileges.
		if readGuard(ctx) != nil || ctx.Err() != nil {
			writeError(w, http.StatusServiceUnavailable, "FAILURE_EVIDENCE_UNAVAILABLE")
			return
		}
		if errors.Is(err, postgres.ErrFailureObservationDenied) {
			writeError(w, http.StatusForbidden, "FAILURE_EVIDENCE_DENIED")
			return
		}
		kind, classifyErr := audit.ClassifyFailureObservation(observation.EventType, observation.Outcome)
		if err != nil || ctx.Err() != nil || observation.Reference != ref ||
			classifyErr != nil || observation.Kind != kind || observation.OccurredAt.IsZero() ||
			!failureEvidenceIdentifier(observation.PolicyRevision, 255) ||
			!failureEvidenceDigest(observation.ArchivePayloadDigest) {
			writeError(w, http.StatusServiceUnavailable, "FAILURE_EVIDENCE_UNAVAILABLE")
			return
		}

		after, err := authority.CheckFailureEvidence(ctx, peer, delegation, ref)
		if !acceptFailureEvidenceGrant(w, ctx, ref, after, err) {
			return
		}
		if before.RevisionDigest != after.RevisionDigest || !time.Now().Before(before.ExpiresAt) {
			writeError(w, http.StatusForbidden, "FAILURE_EVIDENCE_DENIED")
			return
		}
		if !failureEvidencePeer(r, peer) {
			writeError(w, http.StatusUnauthorized, "UNAUTHENTICATED")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"schema_version": failureEvidenceSchema, "tenant_id": ref.TenantID,
			"project_id": ref.ProjectID, "subject_id": ref.SubjectID,
			"run_intent_id": ref.RunIntentID, "request_digest": ref.RequestDigest,
			"run_id": ref.RunID, "attempt_id": ref.AttemptID, "turn_id": ref.TurnID,
			"event_id": ref.EventID, "event_type": observation.EventType,
			"outcome": observation.Outcome, "kind": observation.Kind,
			"occurred_at": observation.OccurredAt.UTC(), "policy_revision": observation.PolicyRevision,
			"archive_payload_digest": observation.ArchivePayloadDigest,
			"effect_disposition":     "NOT_ATTESTED",
		})
	}), nil
}

func missingFailureEvidenceDependency(v any) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return r.IsNil()
	default:
		return false
	}
}

func failureEvidenceIdentifier(s string, limit int) bool {
	return s != "" && len(s) <= limit && utf8.ValidString(s) &&
		strings.TrimSpace(s) == s && !strings.ContainsAny(s, "\x00\r\n\t")
}

func failureEvidenceDigest(s string) bool {
	if len(s) != 71 || !strings.HasPrefix(s, "sha256:") || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s[7:])
	return err == nil
}

func failureEvidencePeer(r *http.Request, peer string) bool {
	if !verifyWorkloadPeer(r, peer) {
		return false
	}
	leaf := r.TLS.PeerCertificates[0]
	now := time.Now()
	if leaf.IsCA || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return false
	}
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageClientAuth {
			return true
		}
	}
	return false
}

func failureEvidenceDelegation(r *http.Request) (string, bool) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") {
		return "", false
	}
	token := strings.TrimPrefix(values[0], "Bearer ")
	if len(token) == 0 || len(token) > 4096 {
		return "", false
	}
	for _, c := range token {
		if c <= 32 || c >= 127 || c == ',' {
			return "", false
		}
	}
	return token, true
}

func readFailureEvidenceRef(w http.ResponseWriter, r *http.Request, tenant string) (postgres.FailureObservationRef, bool) {
	var empty postgres.FailureObservationRef
	if r.URL.Path != FailureEvidencePath || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		return empty, false
	}
	ct := r.Header.Values("Content-Type")
	if len(ct) != 1 {
		return empty, false
	}
	media, _, err := mime.ParseMediaType(ct[0])
	if err != nil || media != "application/json" {
		return empty, false
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
	if err != nil || !utf8.Valid(raw) || validateUniqueJSON(raw) != nil {
		return empty, false
	}
	var fields map[string]string
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 8 {
		return empty, false
	}
	for _, k := range []string{"project_id", "subject_id", "run_intent_id", "request_digest", "run_id", "attempt_id", "turn_id", "event_id"} {
		if fields[k] == "" {
			return empty, false
		}
	}
	ref := postgres.FailureObservationRef{
		TenantID: tenant, ProjectID: fields["project_id"], SubjectID: fields["subject_id"],
		RunIntentID: fields["run_intent_id"], RequestDigest: fields["request_digest"],
		RunID: fields["run_id"], AttemptID: fields["attempt_id"], TurnID: fields["turn_id"], EventID: fields["event_id"],
	}
	return ref, ref.Validate() == nil
}

func acceptFailureEvidenceGrant(w http.ResponseWriter, ctx context.Context, ref postgres.FailureObservationRef, grant FailureEvidenceGrant, err error) bool {
	if errors.Is(err, ErrFailureEvidenceAccessDenied) {
		writeError(w, http.StatusForbidden, "FAILURE_EVIDENCE_DENIED")
		return false
	}
	if err != nil || ctx.Err() != nil {
		writeError(w, http.StatusServiceUnavailable, "FAILURE_EVIDENCE_UNAVAILABLE")
		return false
	}
	if grant.Reference != ref || !failureEvidenceDigest(grant.RevisionDigest) || !time.Now().Before(grant.ExpiresAt) {
		writeError(w, http.StatusForbidden, "FAILURE_EVIDENCE_DENIED")
		return false
	}
	return true
}
