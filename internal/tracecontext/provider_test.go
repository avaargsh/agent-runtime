package tracecontext

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func TestWorkerTracerProviderSamplingAndFlush(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	provider, err := NewWorkerTracerProvider(exporter)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := provider.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	})
	tracer := provider.Tracer("test")
	for _, parent := range []string{sampleParent, "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00", ""} {
		ctx := propagation.TraceContext{}.Extract(t.Context(), propagation.MapCarrier{"traceparent": parent})
		_, span := tracer.Start(ctx, "runtime.temporal.activity")
		span.End()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := provider.ForceFlush(ctx); err != nil {
		t.Fatal(err)
	}
	spans := exporter.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("sampled spans = %d, want 1", len(spans))
	}
	got := spans[0]
	parent := trace.SpanContextFromContext(propagation.TraceContext{}.Extract(t.Context(), propagation.MapCarrier{"traceparent": sampleParent}))
	if got.SpanContext.TraceID() != parent.TraceID() || got.Parent.SpanID() != parent.SpanID() || got.SpanContext.SpanID() == parent.SpanID() {
		t.Fatal("exported span lost its parent or reused Span ID")
	}
	service := false
	for _, attr := range got.Resource.Attributes() {
		if string(attr.Key) == "service.name" && attr.Value.AsString() == "agent-runtime" {
			service = true
		}
	}
	if !service {
		t.Fatal("missing fixed Runtime resource identity")
	}
}

type blockedSpanExporter struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (e *blockedSpanExporter) ExportSpans(ctx context.Context, _ []sdktrace.ReadOnlySpan) error {
	e.once.Do(func() { close(e.entered) })
	select {
	case <-e.release:
		return errors.New("test exporter unavailable")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (*blockedSpanExporter) Shutdown(context.Context) error { return nil }

func TestWorkerTracerProviderDoesNotBlockActivityOnExporterBackpressure(t *testing.T) {
	exporter := &blockedSpanExporter{entered: make(chan struct{}), release: make(chan struct{})}
	provider, err := NewWorkerTracerProvider(exporter)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		close(exporter.release)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := provider.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	}()
	ctx := propagation.TraceContext{}.Extract(t.Context(), propagation.MapCarrier{"traceparent": sampleParent})
	tracer := provider.Tracer("test")
	_, span := tracer.Start(ctx, "first")
	span.End()
	select {
	case <-exporter.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("batch exporter was not called")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 4096; i++ {
			_, span := tracer.Start(ctx, "activity")
			span.End()
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("blocked exporter stalled span completion")
	}
}

func TestWorkerTracerProviderRequiresExplicitExporter(t *testing.T) {
	if _, err := NewWorkerTracerProvider(nil); err == nil {
		t.Fatal("missing exporter silently enabled a recording provider")
	}
}
