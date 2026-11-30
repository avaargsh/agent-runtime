package workflows

import (
	"context"
	"errors"
	"testing"

	"github.com/avaargsh/agent-runtime/internal/decision"
	"github.com/avaargsh/agent-runtime/internal/tracecontext"
	commonpb "go.temporal.io/api/common/v1"
	"go.opentelemetry.io/otel/baggage"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/converter"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"
)

func TestRunTraceContextSurvivesActivityRetry(t *testing.T) {
	const parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"
	payload, err := converter.GetDefaultDataConverter().ToPayload(parent)
	if err != nil {
		t.Fatal(err)
	}
	s := &testsuite.WorkflowTestSuite{}
	s.SetContextPropagators([]workflow.ContextPropagator{tracecontext.TemporalPropagator{}})
	s.SetHeader(&commonpb.Header{Fields: map[string]*commonpb.Payload{
		"runtime.traceparent.v1": payload,
		"baggage":                payload,
	}})
	env := s.NewTestWorkflowEnvironment()
	turn := sampleTurn()
	env.RegisterActivityWithOptions(func(ctx context.Context, got decision.Turn) (decision.Result, error) {
		if got != turn || tracecontext.TraceParent(ctx) != parent || baggage.FromContext(ctx).Len() != 0 {
			return decision.Result{}, errors.New("trace or business identity changed")
		}
		if activity.GetInfo(ctx).Attempt == 1 {
			return decision.Result{}, errors.New("test-only retry")
		}
		return decision.Result{ProtocolVersion: "v0.1", InvocationID: turn.InvocationID, Kind: "final_response", Text: "retry-ok"}, nil
	}, activity.RegisterOptions{Name: "InvokeDecision"})
	env.ExecuteWorkflow(Run, turn)
	if err := env.GetWorkflowError(); err != nil {
		t.Fatal(err)
	}
	var got decision.Result
	if err := env.GetWorkflowResult(&got); err != nil || got.Text != "retry-ok" {
		t.Fatalf("unexpected retry result: %+v %v", got, err)
	}
}
