package tracecontext

import (
	"errors"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// NewWorkerTracerProvider owns an explicitly supplied exporter. The caller
// must stop its Worker before shutting the provider down with a bounded
// context. No global provider, ambient endpoint, or usage ledger is selected.
// Recording is best effort: a full queue drops telemetry, never business work.
func NewWorkerTracerProvider(exporter sdktrace.SpanExporter) (*sdktrace.TracerProvider, error) {
	if exporter == nil {
		return nil, errors.New("Runtime trace exporter must be explicitly configured")
	}
	return sdktrace.NewTracerProvider(
		sdktrace.WithResource(resource.NewSchemaless(attribute.String("service.name", "agent-runtime"))),
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.NeverSample())),
		sdktrace.WithBatcher(exporter,
			sdktrace.WithMaxQueueSize(1024),
			sdktrace.WithMaxExportBatchSize(128),
			sdktrace.WithBatchTimeout(500*time.Millisecond),
			sdktrace.WithExportTimeout(3*time.Second),
		),
	), nil
}
