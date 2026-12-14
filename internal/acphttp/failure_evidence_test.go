package acphttp_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/acphttp"
	"github.com/avaargsh/agent-runtime/internal/audit"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
)

type failureReadFunc func(context.Context, postgres.FailureObservationRef) (postgres.HistoricalFailureObservation, error)

func (f failureReadFunc) ReadHistoricalFailureObservation(ctx context.Context, ref postgres.FailureObservationRef) (postgres.HistoricalFailureObservation, error) {
	return f(ctx, ref)
}

type failureGrantFunc func(context.Context, string, string, postgres.FailureObservationRef) (acphttp.FailureEvidenceGrant, error)

func (f failureGrantFunc) CheckFailureEvidence(ctx context.Context, peer, delegation string, ref postgres.FailureObservationRef) (acphttp.FailureEvidenceGrant, error) {
	return f(ctx, peer, delegation, ref)
}

func TestFailureEvidenceHandlerChecksCurrentGrantBeforeAndAfterRead(t *testing.T) {
	const peer = "spiffe://example.org/data-agent"
	const id = "11111111-1111-4111-8111-111111111111"
	digest := "sha256:" + strings.Repeat("a", 64)
	body := `{"project_id":"project-1","subject_id":"subject-1","run_intent_id":"` + id +
		`","request_digest":"` + digest + `","run_id":"` + id + `","attempt_id":"` + id +
		`","turn_id":"` + id + `","event_id":"event-1"}`
	for _, tc := range []struct {
		name                  string
		status, checks, reads int
	}{
		{"allowed", 200, 2, 1},
		{"no_tls", 401, 0, 0},
		{"expired_peer", 401, 0, 0},
		{"no_delegation", 401, 0, 0},
		{"duplicate_delegation", 401, 0, 0},
		{"duplicate_field", 400, 0, 0},
		{"tenant_override", 400, 0, 0},
		{"bad_selector", 400, 0, 0},
		{"denied", 403, 1, 0},
		{"grant_wrong_scope", 403, 1, 0},
		{"grant_expired", 403, 1, 0},
		{"authority_unavailable", 503, 1, 0},
		{"source_denied", 403, 1, 1},
		{"source_wrong_scope", 503, 1, 1},
		{"source_wrong_outcome", 503, 1, 1},
		{"revoked_during_read", 403, 2, 1},
		{"revision_changed", 403, 2, 1},
		{"postflight_unavailable", 503, 2, 1},
		{"role_denied_before", 503, 1, 0},
		{"role_denied_after", 503, 1, 1},
		{"role_denied_after_missing", 503, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			checks, reads, guards := 0, 0, 0
			authority := failureGrantFunc(func(_ context.Context, gotPeer, delegation string, ref postgres.FailureObservationRef) (acphttp.FailureEvidenceGrant, error) {
				checks++
				if gotPeer != peer || delegation != "opaque-token" || ref.TenantID != "tenant-1" {
					t.Fatal("authority received incorrect scope or credential")
				}
				g := acphttp.FailureEvidenceGrant{Reference: ref, RevisionDigest: digest, ExpiresAt: now.Add(time.Minute)}
				switch {
				case tc.name == "denied" || tc.name == "revoked_during_read" && checks == 2:
					return acphttp.FailureEvidenceGrant{}, acphttp.ErrFailureEvidenceAccessDenied
				case tc.name == "authority_unavailable" || tc.name == "postflight_unavailable" && checks == 2:
					return acphttp.FailureEvidenceGrant{}, errors.New("internal-sensitive-error")
				case tc.name == "grant_wrong_scope":
					g.Reference.SubjectID = "other"
				case tc.name == "grant_expired":
					g.ExpiresAt = now.Add(-time.Minute)
				case tc.name == "revision_changed" && checks == 2:
					g.RevisionDigest = "sha256:" + strings.Repeat("b", 64)
				}
				return g, nil
			})
			reader := failureReadFunc(func(_ context.Context, ref postgres.FailureObservationRef) (postgres.HistoricalFailureObservation, error) {
				reads++
				o := postgres.HistoricalFailureObservation{Reference: ref, EventType: audit.EventModelRequestFailed,
					Outcome: audit.OutcomeFailed, Kind: audit.FailureModelRequest, OccurredAt: now.UTC(),
					PolicyRevision: "original-policy", ArchivePayloadDigest: digest}
				switch tc.name {
				case "source_denied", "role_denied_after_missing":
					return postgres.HistoricalFailureObservation{}, postgres.ErrFailureObservationDenied
				case "source_wrong_scope":
					o.Reference.RunID = "other"
				case "source_wrong_outcome":
					o.Outcome = audit.OutcomeSucceeded
				}
				return o, nil
			})
			guard := func(context.Context) error {
				guards++
				if tc.name == "role_denied_before" || (tc.name == "role_denied_after" || tc.name == "role_denied_after_missing") && guards == 2 {
					return errors.New("internal-sensitive-error")
				}
				return nil
			}
			h, err := acphttp.NewFailureEvidenceHandler(reader, authority, guard, peer, "tenant-1")
			if err != nil {
				t.Fatal(err)
			}
			payload := body
			switch tc.name {
			case "duplicate_field":
				payload = strings.Replace(body, `{"project_id"`, `{"project_id":"forged","project_id"`, 1)
			case "tenant_override":
				payload = strings.Replace(body, "{", `{"tenant_id":"other",`, 1)
			case "bad_selector":
				payload = strings.Replace(body, id, "bad-id", 1)
			}
			req := httptest.NewRequest(http.MethodPost, acphttp.FailureEvidencePath, strings.NewReader(payload))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer opaque-token")
			uri, _ := url.Parse(peer)
			cert := &x509.Certificate{URIs: []*url.URL{uri}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
			req.TLS = &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13,
				PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
			switch tc.name {
			case "no_tls":
				req.TLS = nil
			case "expired_peer":
				cert.NotAfter = now.Add(-time.Minute)
			case "no_delegation":
				req.Header.Del("Authorization")
			case "duplicate_delegation":
				req.Header.Add("Authorization", "Bearer other-token")
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			wantGuards := 0
			if tc.reads == 1 {
				wantGuards = 2
			} else if tc.name == "role_denied_before" {
				wantGuards = 1
			}
			if w.Code != tc.status || checks != tc.checks || reads != tc.reads || guards != wantGuards {
				t.Fatalf("status=%d checks=%d reads=%d guards=%d; want %d/%d/%d/%d", w.Code, checks, reads, guards, tc.status, tc.checks, tc.reads, wantGuards)
			}
			if strings.Contains(w.Body.String(), "opaque-token") || strings.Contains(w.Body.String(), "internal-sensitive-error") ||
				w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("credential, error or caching boundary violated")
			}
			if tc.status != 200 && strings.Contains(w.Body.String(), "original-policy") {
				t.Fatal("denied response exposed historical evidence")
			}
		})
	}
}
