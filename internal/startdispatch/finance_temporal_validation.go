package startdispatch

import (
	"context"
	"time"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/sdk/client"
)

// These names are reserved for disposable history validation. No Worker or
// Activity is registered for them. Do not route production Runs here.
const (
	FinanceValidationWorkflow = "FinanceStartValidationV1"
	FinanceValidationQueue    = "runtime-finance-start-validation-v1"
)

// DisposableFinanceStart uses real Temporal history, but only for an
// isolated, caller-provisioned validation namespace. The SDK client is trusted
// configuration; this adapter does not attest the namespace or its credentials.
type DisposableFinanceStart struct {
	client      client.Client
	preparation bool
}

var _ VerifiedFinanceStart = (*DisposableFinanceStart)(nil)

func NewDisposableFinanceStart(c client.Client) (*DisposableFinanceStart, error) {
	if c == nil {
		return nil, ErrInvalidConfig
	}
	return &DisposableFinanceStart{client: c}, nil
}

// NewDisposableFinancePreparationStart explicitly selects the isolated
// read-only preparation workflow. Existing validation-only histories cannot
// be adopted by this profile. Neither constructor enables business execution.
func NewDisposableFinancePreparationStart(c client.Client) (*DisposableFinanceStart, error) {
	v, err := NewDisposableFinanceStart(c)
	if err != nil {
		return nil, err
	}
	v.preparation = true
	return v, nil
}

func (v *DisposableFinanceStart) profile() startProfile {
	if !v.preparation {
		return financeValidationProfile()
	}
	return startProfile{
		name: run.FinancePreparationWorkflow, queue: run.FinancePreparationQueue,
		argument: func(p ProbeInput) any {
			return run.AcceptedDecisionRef{TenantID: p.TenantID, RunID: p.RunID, WorkflowID: p.WorkflowID,
				RunIntentID: p.RunIntentID, RequestDigest: p.RequestDigest}
		},
	}
}

func financeValidationProfile() startProfile {
	return startProfile{
		name: FinanceValidationWorkflow, queue: FinanceValidationQueue,
		argument: func(p ProbeInput) any { return p },
	}
}

func financeValidationInput(l postgres.RuntimeStartLease) ProbeInput {
	return ProbeInput{
		TenantID: l.TenantID, RunID: l.RunID, RunIntentID: l.RunIntentID,
		RequestDigest: l.RequestDigest, WorkflowID: l.WorkflowID,
	}
}

func (v *DisposableFinanceStart) Start(ctx context.Context, l postgres.RuntimeStartLease) (string, error) {
	if v == nil || v.client == nil || ctx == nil || ctx.Err() != nil {
		return "", ErrInvalidConfig
	}
	input := financeValidationInput(l)
	if l.Attempt != 1 || input.validate() != nil {
		return "", ErrExecutionConflict
	}
	profile := v.profile()
	execution, err := v.client.ExecuteWorkflow(ctx, client.StartWorkflowOptions{
		ID:                                       input.WorkflowID,
		TaskQueue:                                profile.queue,
		WorkflowIDReusePolicy:                    enumspb.WORKFLOW_ID_REUSE_POLICY_REJECT_DUPLICATE,
		WorkflowIDConflictPolicy:                 enumspb.WORKFLOW_ID_CONFLICT_POLICY_FAIL,
		WorkflowExecutionErrorWhenAlreadyStarted: true,
		WorkflowExecutionTimeout:                 5 * time.Minute,
	}, profile.name, profile.argument(input))
	if err != nil {
		return "", ErrUnverifiedStart
	}
	if execution == nil || execution.GetID() != input.WorkflowID || execution.GetRunID() == "" {
		return "", ErrExecutionConflict
	}
	return verifyStart(ctx, v.client, input, execution.GetRunID(), profile)
}

// Inspect never starts a workflow. Missing history is unresolved, not proof
// that another start is safe, even in a disposable namespace.
func (v *DisposableFinanceStart) Inspect(ctx context.Context, l postgres.RuntimeStartLease) (string, error) {
	if v == nil || v.client == nil || ctx == nil || ctx.Err() != nil {
		return "", ErrInvalidConfig
	}
	input := financeValidationInput(l)
	if l.Attempt < 2 || l.Attempt > 5 || input.validate() != nil {
		return "", ErrExecutionConflict
	}
	return verifyStart(ctx, v.client, input, "", v.profile())
}
