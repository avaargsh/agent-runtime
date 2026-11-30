package startdispatch

import (
	"context"
	"errors"
	"time"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/google/uuid"
	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/sdk/client"
)

var ErrUnverifiedCodingCancellation = errors.New("disposable Coding cancellation observation is unverified")

type codingCancelReader interface {
	InspectCodingCancelRequest(context.Context, run.AcceptedCodingRef, string) (postgres.CodingCancelRequest, error)
}

// ObserveDisposableCodingCancellation correlates an immutable Runtime request
// with the exact disposable admission-probe execution and its terminal history.
// It is read-only. Temporal history here does not independently attest the
// request UUID as the cause of cancellation. Success is not authorization to
// change a business Run, release effects, or use a production workflow.
func ObserveDisposableCodingCancellation(ctx context.Context, store codingCancelReader, c client.Client, ref run.AcceptedCodingRef, executionID, requestID string) error {
	if store == nil || c == nil || ref.Validate() != nil {
		return ErrUnverifiedCodingCancellation
	}
	for _, value := range []string{executionID, requestID} {
		id, err := uuid.Parse(value)
		if err != nil || id == uuid.Nil || id.String() != value {
			return ErrUnverifiedCodingCancellation
		}
	}
	workCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	recorded, err := store.InspectCodingCancelRequest(workCtx, ref, executionID)
	if err != nil || recorded.AcceptedCodingRef != ref || recorded.ExecutionID != executionID ||
		recorded.RequestID != requestID || recorded.RecordedAt.IsZero() {
		return ErrUnverifiedCodingCancellation
	}
	input := ProbeInput{TenantID: ref.TenantID, RunID: ref.RunID, RunIntentID: ref.RunIntentID,
		RequestDigest: ref.RequestDigest, WorkflowID: ref.WorkflowID}
	profile := startProfile{name: DevelopmentWorkflow, queue: DevelopmentQueue,
		argument: func(p ProbeInput) any { return p }}
	if actual, err := verifyStart(workCtx, c, input, executionID, profile); err != nil || actual != executionID {
		return ErrUnverifiedCodingCancellation
	}
	description, err := c.DescribeWorkflowExecution(workCtx, ref.WorkflowID, executionID)
	if err != nil || description == nil {
		return ErrUnverifiedCodingCancellation
	}
	info := description.GetWorkflowExecutionInfo()
	if info.GetStatus() != enumspb.WORKFLOW_EXECUTION_STATUS_CANCELED ||
		info.GetExecution().GetWorkflowId() != ref.WorkflowID || info.GetExecution().GetRunId() != executionID {
		return ErrUnverifiedCodingCancellation
	}

	// An incomplete or contradictory history never qualifies. The bounded
	// disposable probe must have one cancellation request followed by one
	// canceled event, with the canceled event at the end of full history.
	history := c.GetWorkflowHistory(workCtx, ref.WorkflowID, executionID, false, enumspb.HISTORY_EVENT_FILTER_TYPE_ALL_EVENT)
	var lastID, requestedID, canceledID int64
	for history.HasNext() {
		if lastID >= 4096 || workCtx.Err() != nil {
			return ErrUnverifiedCodingCancellation
		}
		event, err := history.Next()
		if err != nil || event == nil || event.GetEventId() != lastID+1 || canceledID != 0 {
			return ErrUnverifiedCodingCancellation
		}
		lastID = event.GetEventId()
		switch event.GetEventType() {
		case enumspb.EVENT_TYPE_WORKFLOW_EXECUTION_CANCEL_REQUESTED:
			if requestedID != 0 {
				return ErrUnverifiedCodingCancellation
			}
			requestedID = lastID
		case enumspb.EVENT_TYPE_WORKFLOW_EXECUTION_CANCELED:
			if requestedID == 0 {
				return ErrUnverifiedCodingCancellation
			}
			canceledID = lastID
		}
	}
	if workCtx.Err() != nil || requestedID == 0 || canceledID == 0 || canceledID != lastID {
		return ErrUnverifiedCodingCancellation
	}
	again, err := store.InspectCodingCancelRequest(workCtx, ref, executionID)
	if err != nil || again != recorded {
		return ErrUnverifiedCodingCancellation
	}
	return nil
}
