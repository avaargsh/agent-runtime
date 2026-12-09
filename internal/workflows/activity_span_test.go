package workflows

import (
	"context"
	"errors"
	"testing"

	"github.com/avaargsh/agent-runtime/internal/decision"
	"github.com/avaargsh/agent-runtime/internal/tracecontext"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	commonpb "go.temporal.io/api/common/v1"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/converter"
	"go.temporal.io/sdk/interceptor"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/worker"
	"go.temporal.io/sdk/workflow"
)

func TestActivityRetrySpansShareTraceNotSpanIdentity(t *testing.T) {
	const parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	traceID, err := trace.TraceIDFromHex("4bf92f3577b34da6a3ce929d0e0e4736")
	if err != nil {
		t.Fatal(err)
	}
	parentID, err := trace.SpanIDFromHex("00f067aa0ba902b7")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, incoming string
		wantSpans      int
	}{
		{"sampled", parent, 2},
		{"absent", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorder := tracetest.NewSpanRecorder()
			provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
			defer func() { _ = provider.Shutdown(context.Background()) }()
			s := &testsuite.WorkflowTestSuite{}
			s.SetContextPropagators([]workflow.ContextPropagator{tracecontext.TemporalPropagator{}})
			if tc.incoming != "" {
				payload, err := converter.GetDefaultDataConverter().ToPayload(tc.incoming)
				if err != nil {
					t.Fatal(err)
				}
				s.SetHeader(&commonpb.Header{Fields: map[string]*commonpb.Payload{"runtime.traceparent.v1": payload}})
			}
			env := s.NewTestWorkflowEnvironment()
			env.SetWorkerOptions(worker.Options{Interceptors: []interceptor.WorkerInterceptor{
				tracecontext.NewActivityTracingInterceptor(provider.Tracer("test")),
			}})
			turn := sampleTurn()
			env.RegisterActivityWithOptions(func(ctx context.Context, got decision.Turn) (decision.Result, error) {
				sc := trace.SpanContextFromContext(ctx)
				if got != turn || (tc.incoming != "" && (sc.TraceID() != traceID || sc.SpanID() == parentID || !sc.IsValid())) ||
					(tc.incoming == "" && sc.IsValid()) {
					return decision.Result{}, errors.New("business or trace identity changed")
				}
				if activity.GetInfo(ctx).Attempt == 1 {
					return decision.Result{}, errors.New("secret-test-error-must-not-be-exported")
				}
				return decision.Result{ProtocolVersion: "v0.1", InvocationID: turn.InvocationID, Kind: "final_response", Text: "retry-ok"}, nil
			}, activity.RegisterOptions{Name: "InvokeDecision"})
			env.ExecuteWorkflow(Run, turn)
			if err := env.GetWorkflowError(); err != nil {
				t.Fatal(err)
			}
			var got decision.Result
			if err := env.GetWorkflowResult(&got); err != nil || got.Text != "retry-ok" {
				t.Fatalf("business retry failed: %+v %v", got, err)
			}
			spans := recorder.Ended()
			if len(spans) != tc.wantSpans {
				t.Fatalf("ended spans = %d, want %d", len(spans), tc.wantSpans)
			}
			if tc.wantSpans == 0 {
				return
			}
			if spans[0].SpanContext().SpanID() == spans[1].SpanContext().SpanID() {
				t.Fatal("retry reused Span ID")
			}
			for i, span := range spans {
				if span.SpanContext().TraceID() != traceID || span.Parent().SpanID() != parentID || len(span.Events()) != 0 || span.Status().Description != "" {
					t.Fatalf("unexpected span parent or private error metadata: %v", span.Name())
				}
				found := false
				for _, attr := range span.Attributes() {
					if string(attr.Key) == "runtime.temporal.activity.attempt" && attr.Value.AsInt64() == int64(i+1) {
						found = true
					}
				}
				if !found {
					t.Fatal("missing actual Temporal attempt attribute")
				}
			}
			if spans[0].Status().Code != codes.Error || spans[1].Status().Code != codes.Unset {
				t.Fatal("span status does not match execution outcome")
			}
		})
	}
}
