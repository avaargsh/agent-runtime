package tracecontext

import (
	"context"
	"fmt"
	"testing"

	"go.opentelemetry.io/otel/baggage"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
	commonpb "go.temporal.io/api/common/v1"
	"go.temporal.io/sdk/converter"
)

type testHeader map[string]*commonpb.Payload

func (h testHeader) Set(key string, value *commonpb.Payload) { h[key] = value }
func (h testHeader) Get(key string) (*commonpb.Payload, bool) {
	value, ok := h[key]
	return value, ok
}
func (h testHeader) ForEachKey(f func(string, *commonpb.Payload) error) error {
	for k, v := range h {
		if err := f(k, v); err != nil {
			return err
		}
	}
	return nil
}

const sampleParent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

func TestTemporalTraceHeaderOnly(t *testing.T) {
	p := TemporalPropagator{}
	ctx := propagation.TraceContext{}.Extract(t.Context(), propagation.MapCarrier{
		"traceparent": sampleParent,
		"tracestate":  "vendor=opaque",
	})
	bag, err := baggage.Parse("credential=do-not-forward")
	if err != nil {
		t.Fatal(err)
	}
	ctx = baggage.ContextWithBaggage(ctx, bag)
	h := testHeader{}
	if err := p.Inject(ctx, h); err != nil {
		t.Fatal(err)
	}
	if len(h) != 1 || h[temporalHeader] == nil {
		t.Fatalf("unexpected header keys: %v", h)
	}
	var value string
	if err := converter.GetDefaultDataConverter().FromPayload(h[temporalHeader], &value); err != nil || value != sampleParent {
		t.Fatalf("unexpected trace header %q: %v", value, err)
	}
	got, err := p.Extract(context.Background(), h)
	if err != nil || TraceParent(got) != sampleParent || !trace.SpanContextFromContext(got).IsRemote() ||
		trace.SpanContextFromContext(got).TraceState().Len() != 0 || baggage.FromContext(got).Len() != 0 {
		t.Fatalf("bad restored trace context: %v", err)
	}
}

func TestTemporalTraceHeaderInvalidIsOptional(t *testing.T) {
	p := TemporalPropagator{}
	oversized := &commonpb.Payload{Data: make([]byte, 1024)}
	malformed := &commonpb.Payload{Metadata: map[string][]byte{"encoding": []byte("json/plain")}, Data: []byte("{")}
	badID, err := converter.GetDefaultDataConverter().ToPayload("00-00000000000000000000000000000000-00f067aa0ba902b7-01")
	if err != nil {
		t.Fatal(err)
	}
	for i, header := range []testHeader{
		{}, {temporalHeader: nil}, {temporalHeader: oversized}, {temporalHeader: malformed}, {temporalHeader: badID},
	} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			got, err := p.Extract(t.Context(), header)
			if err != nil || TraceParent(got) != "" {
				t.Fatalf("invalid telemetry changed business context: %v", err)
			}
		})
	}
}
