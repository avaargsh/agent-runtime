package tracecontext

import (
	"context"
	"errors"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// The SDK reports exporter errors through its process-wide error handler.
// Remote status messages are not trusted: a receiver may echo authentication
// headers or other protected metadata. Do not wrap or expose the original
// error. Keep a stable, observable failure signal without changing delivery.
type safeSpanExporter struct {
	next sdktrace.SpanExporter
}

func (e safeSpanExporter) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	if err := e.next.ExportSpans(ctx, spans); err != nil {
		return errors.New("Runtime OTLP span export failed")
	}
	return nil
}

func (e safeSpanExporter) Shutdown(ctx context.Context) error {
	if err := e.next.Shutdown(ctx); err != nil {
		return errors.New("Runtime OTLP exporter shutdown failed")
	}
	return nil
}
