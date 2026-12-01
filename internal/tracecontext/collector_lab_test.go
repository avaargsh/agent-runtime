package tracecontext

import (
	"context"
	"crypto/x509"
	"os"
	"testing"
	"time"

	"go.opentelemetry.io/otel/propagation"
)

// This opt-in test uses a disposable real Collector, not a production sink.
// The workflow independently verifies the Collector's JSON file after stop;
// Shutdown alone is not an acknowledgement of successful span delivery.
func TestRuntimeRealCollectorLab(t *testing.T) {
	endpoint := os.Getenv("RUNTIME_COLLECTOR_LAB_ENDPOINT")
	if endpoint == "" {
		t.Skip("isolated Collector lab not configured")
	}
	ca, err := os.ReadFile(os.Getenv("RUNTIME_COLLECTOR_LAB_CA"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("invalid lab CA")
	}
	for _, tc := range []struct {
		name, token string
		roots       *x509.CertPool
	}{
		{"runtime.collector.lab.accepted", fixtureToken, roots},
		{"runtime.collector.lab.wrong-token", "wrong-test-token-0123456789abcdef", roots},
		{"runtime.collector.lab.untrusted-ca", fixtureToken, x509.NewCertPool()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tracer, shutdown, err := NewOTLPWorkerTracing(t.Context(), endpoint, tc.token, tc.roots)
			if err != nil {
				t.Fatal(err)
			}
			parent := propagation.TraceContext{}.Extract(t.Context(), propagation.MapCarrier{"traceparent": sampleParent})
			_, span := tracer.Start(parent, tc.name)
			sc := span.SpanContext()
			span.End()
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			// Export failure is optional telemetry; the file verifier checks
			// actual admission and rejects any unexpected span.
			_ = shutdown(ctx)
			if !sc.IsValid() {
				t.Fatal("missing span context")
			}
			t.Logf("lab span %s trace=%s span=%s", tc.name, sc.TraceID(), sc.SpanID())
		})
	}
}
