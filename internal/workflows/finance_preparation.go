package workflows

import (
	"time"

	"github.com/avaargsh/agent-runtime/internal/run"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"
)

// FinancePreparation completes only an isolated, read-only readiness check.
// It does not mark the Runtime Run successful. Do not route production
// finance Outbox events to this development workflow.
func FinancePreparation(ctx workflow.Context, ref run.AcceptedDecisionRef) (run.FinancePreparationReceipt, error) {
	info := workflow.GetInfo(ctx)
	if ref.Validate() != nil || info.WorkflowExecution.ID != ref.WorkflowID || info.TaskQueueName != run.FinancePreparationQueue {
		return run.FinancePreparationReceipt{}, temporal.NewNonRetryableApplicationError(
			"finance correlation denied", "FINANCE_CORRELATION_DENIED", nil)
	}
	ctx = workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout:    5 * time.Second,
		ScheduleToCloseTimeout: 45 * time.Second,
		RetryPolicy: &temporal.RetryPolicy{
			InitialInterval:    time.Second,
			BackoffCoefficient: 2,
			MaximumAttempts:    5,
		},
	})
	var receipt run.FinancePreparationReceipt
	if err := workflow.ExecuteActivity(ctx, run.FinancePreparationActivity, ref).Get(ctx, &receipt); err != nil {
		return run.FinancePreparationReceipt{}, err
	}
	if !receipt.Matches(ref, info.WorkflowExecution.RunID) {
		return run.FinancePreparationReceipt{}, temporal.NewNonRetryableApplicationError(
			"finance receipt correlation denied", "FINANCE_CORRELATION_DENIED", nil)
	}
	return receipt, nil
}
