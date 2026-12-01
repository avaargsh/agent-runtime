// Package tracecontext carries optional observability identity without
// granting business authority or persisting arbitrary metadata in history.
package tracecontext

import (
	"context"

	"go.opentelemetry.io/otel/propagation"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/converter"
	"go.temporal.io/sdk/workflow"
)

const temporalHeader = "runtime.traceparent.v1"

type workflowKey struct{}

// TraceParent returns the official W3C representation of an existing valid
// span context. Tracestate and baggage are not part of this boundary.
func TraceParent(ctx context.Context) string {
	carrier := propagation.MapCarrier{}
	propagation.TraceContext{}.Inject(ctx, carrier)
	return carrier.Get("traceparent")
}

// TemporalPropagator stores only the traceparent string in Temporal headers.
// Missing or malformed observability metadata never fails business execution.
// Workflow code stores a deterministic string; it does not create spans.
type TemporalPropagator struct{}

var _ workflow.ContextPropagator = TemporalPropagator{}

// ClientOptions configures the same carrier on Runtime starter and worker.
// Other services must explicitly adopt the contract before claiming a
// cross-service trace.
func ClientOptions(address string) client.Options {
	return client.Options{
		HostPort:           address,
		ContextPropagators: []workflow.ContextPropagator{TemporalPropagator{}},
	}
}

func (TemporalPropagator) Inject(ctx context.Context, writer workflow.HeaderWriter) error {
	return writeHeader(TraceParent(ctx), writer)
}

func (TemporalPropagator) Extract(ctx context.Context, reader workflow.HeaderReader) (context.Context, error) {
	parent := readHeader(reader)
	if parent == "" {
		return ctx, nil
	}
	return propagation.TraceContext{}.Extract(ctx, propagation.MapCarrier{"traceparent": parent}), nil
}

func (TemporalPropagator) InjectFromWorkflow(ctx workflow.Context, writer workflow.HeaderWriter) error {
	parent, _ := ctx.Value(workflowKey{}).(string)
	return writeHeader(parent, writer)
}

func (TemporalPropagator) ExtractToWorkflow(ctx workflow.Context, reader workflow.HeaderReader) (workflow.Context, error) {
	return workflow.WithValue(ctx, workflowKey{}, readHeader(reader)), nil
}

func writeHeader(parent string, writer workflow.HeaderWriter) error {
	if parent == "" {
		return nil
	}
	payload, err := converter.GetDefaultDataConverter().ToPayload(parent)
	if err == nil {
		writer.Set(temporalHeader, payload)
	}
	// A telemetry serialization failure must not block the Run.
	return nil
}

func readHeader(reader workflow.HeaderReader) string {
	payload, ok := reader.Get(temporalHeader)
	if !ok || payload == nil || len(payload.Data) > 128 || string(payload.Metadata["encoding"]) != "json/plain" {
		return ""
	}
	var parent string
	if err := converter.GetDefaultDataConverter().FromPayload(payload, &parent); err != nil {
		return ""
	}
	// Validate and canonicalize using the upstream W3C implementation.
	ctx := propagation.TraceContext{}.Extract(context.Background(), propagation.MapCarrier{"traceparent": parent})
	return TraceParent(ctx)
}
