package decision

import (
	"fmt"
	"net/http"
	"testing"

	"go.opentelemetry.io/otel/baggage"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// Exercise the real HTTP request, not a mock propagator. Trace correlation
// must not carry arbitrary vendor state, baggage, or authorization claims
// across the protected Decision egress boundary.
func TestDecisionHTTPTraceContext(t *testing.T) {
	const sampled = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	const unsampled = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"
	for _, tc := range []struct {
		name, incoming, want string
	}{
		{"sampled", sampled, sampled},
		{"unsampled", unsampled, unsampled},
		{"invalid", "00-00000000000000000000000000000000-00f067aa0ba902b7-01", ""},
		{"absent", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := decisionAuditContext(t)
			ctx = propagation.TraceContext{}.Extract(ctx, propagation.MapCarrier{
				"traceparent": tc.incoming,
				"tracestate":  "vendor=opaque",
			})
			bag, err := baggage.Parse("tenant=untrusted,credential=do-not-forward")
			if err != nil {
				t.Fatal(err)
			}
			ctx = baggage.ContextWithBaggage(ctx, bag)
			endpoint := setup(t, func(w http.ResponseWriter, r *http.Request) {
				if got := r.Header.Get("traceparent"); got != tc.want {
					t.Errorf("traceparent = %q, want %q", got, tc.want)
				}
				if len(r.Header.Values("tracestate")) != 0 || len(r.Header.Values("baggage")) != 0 {
					t.Error("opaque trace metadata crossed protected Decision egress")
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"protocol_version":"v0.1","invocation_id":"inv-1","kind":"final_response","text":"ok"}`)
			})
			result, err := auditedClient(endpoint, passThroughProtector{}).Invoke(ctx, sample(), sampleIdentity())
			if err != nil || result.Text != "ok" {
				t.Fatalf("Decision behavior changed: result=%+v err=%v", result, err)
			}
		})
	}
}

func TestDecisionHTTPTraceContextDoesNotGrantAuthority(t *testing.T) {
	ctx := propagation.TraceContext{}.Extract(t.Context(), propagation.MapCarrier{
		"traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
	})
	if !trace.SpanContextFromContext(ctx).IsValid() {
		t.Fatal("fixture lacks a valid span context")
	}
	endpoint := setup(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("trace context bypassed trusted security context")
		w.WriteHeader(http.StatusInternalServerError)
	})
	_, err := auditedClient(endpoint, passThroughProtector{}).Invoke(ctx, sample(), sampleIdentity())
	if err != ErrSecurityContextUnavailable {
		t.Fatalf("expected missing security context rejection, got %v", err)
	}
}
