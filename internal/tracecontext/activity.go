package tracecontext

import (
	"context"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/interceptor"
)

// NewActivityTracingInterceptor starts a child span for each Activity
// execution when a valid parent exists. It never executes in Workflow
// replay and never grants authority or changes Temporal retry policy.
// A deployment without a recording tracer continues to propagate context.
func NewActivityTracingInterceptor(tracer trace.Tracer) interceptor.WorkerInterceptor {
	return &activityTracingInterceptor{tracer: tracer}
}

type activityTracingInterceptor struct {
	interceptor.WorkerInterceptorBase
	tracer trace.Tracer
}

func (i *activityTracingInterceptor) InterceptActivity(_ context.Context, next interceptor.ActivityInboundInterceptor) interceptor.ActivityInboundInterceptor {
	return &activityTracingInbound{
		ActivityInboundInterceptorBase: interceptor.ActivityInboundInterceptorBase{Next: next},
		tracer:                         i.tracer,
	}
}

type activityTracingInbound struct {
	interceptor.ActivityInboundInterceptorBase
	tracer trace.Tracer
}

func (i *activityTracingInbound) ExecuteActivity(ctx context.Context, input *interceptor.ExecuteActivityInput) (any, error) {
	if i.tracer == nil || !trace.SpanContextFromContext(ctx).IsValid() {
		return i.Next.ExecuteActivity(ctx, input)
	}
	info := activity.GetInfo(ctx)
	ctx, span := i.tracer.Start(ctx, "runtime.temporal.activity",
		trace.WithSpanKind(trace.SpanKindInternal),
		trace.WithAttributes(
			attribute.String("runtime.temporal.activity.name", info.ActivityType.Name),
			attribute.Int64("runtime.temporal.activity.attempt", int64(info.Attempt)),
		),
	)
	defer span.End()
	result, err := i.Next.ExecuteActivity(ctx, input)
	if err != nil {
		// Error strings and exception events may contain protected input.
		// Record status only; return the original error unchanged.
		span.SetStatus(codes.Error, "")
	}
	return result, err
}
