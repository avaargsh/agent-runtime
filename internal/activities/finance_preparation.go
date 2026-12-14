package activities

import (
	"context"
	"errors"

	"github.com/avaargsh/agent-runtime/internal/financeinput"
	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/temporal"
)

type FinancePreparationStore interface {
	LoadFinancePreparation(context.Context, run.AcceptedDecisionRef, string) (postgres.FinancePreparation, error)
}

type FinancePreparation struct {
	Store FinancePreparationStore
}

// CheckFinancePreparation performs a bounded read, with no query execution,
// external egress or state transition. A missing delivered start can be a
// transient ordering race, so the workflow may retry only this read.
func (a *FinancePreparation) CheckFinancePreparation(ctx context.Context, ref run.AcceptedDecisionRef) (run.FinancePreparationReceipt, error) {
	deny := func() (run.FinancePreparationReceipt, error) {
		return run.FinancePreparationReceipt{}, temporal.NewNonRetryableApplicationError(
			"finance correlation denied", "FINANCE_CORRELATION_DENIED", nil)
	}
	if ctx == nil || ctx.Err() != nil || a == nil || a.Store == nil || ref.Validate() != nil || !activity.IsActivity(ctx) {
		return deny()
	}
	info := activity.GetInfo(ctx)
	if info.WorkflowType == nil || info.WorkflowType.Name != run.FinancePreparationWorkflow ||
		info.TaskQueue != run.FinancePreparationQueue || info.WorkflowExecution.ID != ref.WorkflowID ||
		info.WorkflowExecution.RunID == "" {
		return deny()
	}
	prepared, err := a.Store.LoadFinancePreparation(ctx, ref, info.WorkflowExecution.RunID)
	if err != nil {
		if errors.Is(err, postgres.ErrFinancePreparationDenied) || errors.Is(err, run.ErrRepositoryUnavailable) {
			return run.FinancePreparationReceipt{}, temporal.NewApplicationError("finance preparation not available", "FINANCE_PREPARATION_UNAVAILABLE")
		}
		return deny()
	}
	receipt := run.FinancePreparationReceipt{Turn: prepared.Turn}
	if ctx.Err() != nil || !receipt.Matches(ref, info.WorkflowExecution.RunID) ||
		prepared.Identity.Validate() != nil || prepared.Identity.TenantID != ref.TenantID ||
		prepared.Identity.RunID != ref.RunID || prepared.Principal.Validate() != nil || !validFinanceQueryProjection(prepared.Query) {
		return deny()
	}
	return receipt, nil
}

// Decode the projected query through the same structure adapter; never
// return its contents or validation details to the workflow.
func validFinanceQueryProjection(query []byte) bool {
	envelope := append([]byte(`{"schema":"data-agent.finance-query.v1","query":`), query...)
	envelope = append(envelope, '}')
	_, err := financeinput.Decode(envelope)
	return err == nil
}
