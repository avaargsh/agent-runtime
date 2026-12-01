package decisioncontinuation

import (
	"errors"
	"net/http"
	"testing"

	"github.com/avaargsh/agent-runtime/internal/decision"
	"github.com/avaargsh/agent-runtime/internal/run"
	"go.opentelemetry.io/otel/baggage"
	"go.opentelemetry.io/otel/propagation"
)

// Exercise the actual continuation client used by Runtime's Activity over
// real TLS 1.3 mutual authentication, including denial of revoked authority.
func TestRuntimeContinuationTraceContext(t *testing.T) {
	const parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	a := fixtureAuthority()
	want := fixtureReceipt(t, a)
	raw := mustJSON(t, want)
	for _, tc := range []struct {
		name, incoming, expected string
		status                   int
	}{
		{"verified receipt", parent, parent, http.StatusOK},
		{"revoked authority", parent, parent, http.StatusForbidden},
		{"no context", "", "", http.StatusOK},
		{"invalid context", "invalid", "", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := propagation.TraceContext{}.Extract(t.Context(), propagation.MapCarrier{
				"traceparent": tc.incoming,
				"tracestate":  "vendor=opaque",
			})
			bag, err := baggage.Parse("credential=do-not-forward")
			if err != nil {
				t.Fatal(err)
			}
			ctx = baggage.ContextWithBaggage(ctx, bag)
			origin, transportClient := tlsDecisionFixture(t, decisionPeer, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/internal/v1/decision-turns/"+a.RunID+"/"+a.InvocationID+"/verify" {
					t.Error("unexpected verification request")
				}
				if got := r.Header.Get("traceparent"); got != tc.expected {
					t.Errorf("traceparent = %q, want %q", got, tc.expected)
				}
				if len(r.Header.Values("tracestate")) != 0 || len(r.Header.Values("baggage")) != 0 {
					t.Error("opaque metadata crossed continuation boundary")
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(tc.status)
				if tc.status == http.StatusOK {
					_, _ = w.Write(raw)
				}
			}))
			tlsConfig := transportClient.Transport.(*http.Transport).TLSClientConfig
			reader, err := decision.NewContinuationClient(origin, decisionPeer, tlsConfig.RootCAs, tlsConfig.Certificates[0])
			if err != nil {
				t.Fatal(err)
			}
			got, err := reader.Verify(ctx, a)
			if tc.status == http.StatusForbidden {
				if !errors.Is(err, run.ErrDecisionPreparationDenied) || got != (run.DecisionContinuationReceipt{}) {
					t.Fatalf("trace context changed revocation handling: %+v %v", got, err)
				}
				return
			}
			if err != nil || got != want {
				t.Fatalf("receipt verification changed: %+v %v", got, err)
			}
		})
	}
}
