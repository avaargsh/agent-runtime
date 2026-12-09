package tracecontext

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
	collectorpb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const fixtureToken = "test-only-runtime-token-0123456789abcdef"

type traceReceiver struct {
	collectorpb.UnimplementedTraceServiceServer
	requests chan *collectorpb.ExportTraceServiceRequest
}

func (r *traceReceiver) Export(ctx context.Context, in *collectorpb.ExportTraceServiceRequest) (*collectorpb.ExportTraceServiceResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	auth := md.Get("authorization")
	if len(auth) != 1 || auth[0] != "Bearer "+fixtureToken {
		return nil, status.Error(codes.Unauthenticated, "invalid fixture credentials")
	}
	r.requests <- in
	return &collectorpb.ExportTraceServiceResponse{}, nil
}

func TestOTLPWorkerTracingRealTLS(t *testing.T) {
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer fixture.Close()
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS12, Certificates: fixture.TLS.Certificates,
	})))
	receiver := &traceReceiver{requests: make(chan *collectorpb.ExportTraceServiceRequest, 2)}
	collectorpb.RegisterTraceServiceServer(server, receiver)
	go func() { _ = server.Serve(listener) }()
	defer server.Stop()

	tracer, shutdown, err := NewOTLPWorkerTracing(t.Context(), listener.Addr().String(), fixtureToken, roots)
	if err != nil {
		t.Fatal(err)
	}
	parentCtx := propagation.TraceContext{}.Extract(t.Context(), propagation.MapCarrier{"traceparent": sampleParent})
	parent := trace.SpanContextFromContext(parentCtx)
	_, span := tracer.Start(parentCtx, "runtime.temporal.activity")
	child := span.SpanContext()
	span.End()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case request := <-receiver.requests:
		resources := request.GetResourceSpans()
		if len(resources) != 1 || len(resources[0].GetScopeSpans()) != 1 || len(resources[0].GetScopeSpans()[0].GetSpans()) != 1 {
			t.Fatal("unexpected exported batch shape")
		}
		got := resources[0].GetScopeSpans()[0].GetSpans()[0]
		traceID, spanID, parentID := child.TraceID(), child.SpanID(), parent.SpanID()
		if string(got.GetTraceId()) != string(traceID[:]) || string(got.GetSpanId()) != string(spanID[:]) || string(got.GetParentSpanId()) != string(parentID[:]) || child.SpanID() == parent.SpanID() {
			t.Fatal("OTLP lost trace or parent identity")
		}
	case <-ctx.Done():
		t.Fatal("no authenticated TLS export received")
	}
}

func TestOTLPWorkerTracingRequiresExplicitSecureConfig(t *testing.T) {
	for _, tc := range []struct{ endpoint, token string }{
		{"http://localhost:4317", fixtureToken},
		{"localhost:4317/path", fixtureToken},
		{"localhost:0", fixtureToken},
		{"localhost:4317", ""},
		{"localhost:4317", strings.Repeat("a", 32) + "\n"},
		{"", fixtureToken},
	} {
		if _, _, err := NewOTLPWorkerTracing(t.Context(), tc.endpoint, tc.token, nil); err == nil {
			t.Fatal("unsafe or partial configuration accepted")
		}
	}
	tracer, shutdown, err := NewOTLPWorkerTracing(t.Context(), "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	parentCtx := propagation.TraceContext{}.Extract(t.Context(), propagation.MapCarrier{"traceparent": sampleParent})
	ctx, span := tracer.Start(parentCtx, "disabled")
	span.End()
	if TraceParent(ctx) != sampleParent {
		t.Fatal("disabled exporter lost context")
	}
	if err := shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
}
