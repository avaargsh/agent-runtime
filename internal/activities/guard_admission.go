package activities

import (
	"context"

	"github.com/avaargsh/agent-runtime/internal/decision"
	"github.com/avaargsh/agent-runtime/internal/guard"
	"github.com/avaargsh/agent-runtime/internal/run"
	"go.temporal.io/sdk/activity"
)

type GuardAdmission struct {
	Store    guard.Store
	Decision *decision.ContinuationClient
	Client   *guard.Client
	Binding  guard.Binding
	TenantID string
}

// AdmitMetrics performs unique admission of a decision-selected read-only
// Step. The workflow carries no credential, tool args, policy or endpoint.
func (a *GuardAdmission) AdmitMetrics(ctx context.Context, cp run.DecisionCheckpoint) (run.GuardAdmissionCheckpoint, error) {
	var empty run.GuardAdmissionCheckpoint
	if a == nil || a.Store == nil || a.Decision == nil || a.Client == nil || a.TenantID == "" || a.TenantID != cp.TenantID || !activity.IsActivity(ctx) || cp.Phase != run.DecisionAccepted {
		return empty, guard.ErrDenied
	}
	info := activity.GetInfo(ctx)
	if info.WorkflowExecution.ID != cp.WorkflowID || info.WorkflowExecution.RunID != cp.ExecutionID ||
		info.WorkflowType.Name != "AcceptedDecisionV1" || info.TaskQueue != "runtime-accepted-decision-development-v1" {
		return empty, guard.ErrDenied
	}
	p, selection, err := guard.AdmitAcceptedMetrics(ctx, a.Store, a.Decision, a.Client, cp, a.Binding)
	if err != nil {
		return empty, err
	}
	result := run.GuardAdmissionCheckpoint{RunID: cp.RunID, AttemptID: cp.AttemptID, TurnID: cp.TurnID, DecisionID: cp.DecisionID, PlanHash: cp.PlanHash,
		StepID: selection.StepID, ProposalID: p.ID, OperationID: p.GuardOperationID, Phase: run.GuardAdmissionLinked}
	if !result.Matches(cp) {
		return empty, guard.ErrDenied
	}
	return result, nil
}

// CompleteKnownRead consumes only a current authenticated result receipt.
// A committed local result is inspected first so a lost Activity ACK never
// repeats the provider action or requires a still-active execution permit.
func (a *GuardAdmission) CompleteKnownRead(ctx context.Context, cp run.DecisionCheckpoint, link run.GuardAdmissionCheckpoint) (run.KnownReadCheckpoint, error) {
	var zero run.KnownReadCheckpoint
	if a == nil || a.Client == nil || a.TenantID != cp.TenantID || !activity.IsActivity(ctx) || !link.Matches(cp) {
		return zero, guard.ErrDenied
	}
	info := activity.GetInfo(ctx)
	if info.WorkflowExecution.ID != cp.WorkflowID || info.WorkflowExecution.RunID != cp.ExecutionID || info.WorkflowType.Name != "AcceptedDecisionV1" || info.TaskQueue != "runtime-accepted-decision-development-v1" {
		return zero, guard.ErrDenied
	}
	store, ok := a.Store.(interface {
		ReadCommittedKnownRead(context.Context, run.DecisionCheckpoint, run.GuardAdmissionCheckpoint) (run.KnownReadCheckpoint, bool, error)
		CommitKnownReadResult(context.Context, run.DecisionCheckpoint, run.GuardAdmissionCheckpoint, run.KnownReadReceipt) (run.KnownReadCheckpoint, error)
	})
	if !ok {
		return zero, guard.ErrDenied
	}
	existing, done, err := store.ReadCommittedKnownRead(ctx, cp, link)
	if err != nil {
		return zero, err
	}
	if done {
		return existing, nil
	}
	receipt, err := a.Client.ReadKnownResult(ctx, cp, link)
	if err != nil {
		return zero, err
	}
	return store.CommitKnownReadResult(ctx, cp, link, receipt)
}

// InspectKnownReadCheckpoint is recovery-only, including cancellation after
// an uncertain completion ACK. It never queries the provider or Guard.
func (a *GuardAdmission) InspectKnownReadCheckpoint(ctx context.Context, cp run.DecisionCheckpoint, link run.GuardAdmissionCheckpoint) (run.KnownReadCheckpoint, error) {
	var zero run.KnownReadCheckpoint
	if a == nil || a.TenantID != cp.TenantID || !activity.IsActivity(ctx) || !link.Matches(cp) {
		return zero, guard.ErrDenied
	}
	info := activity.GetInfo(ctx)
	if info.WorkflowExecution.ID != cp.WorkflowID || info.WorkflowExecution.RunID != cp.ExecutionID || info.WorkflowType.Name != "AcceptedDecisionV1" || info.TaskQueue != "runtime-accepted-decision-development-v1" {
		return zero, guard.ErrDenied
	}
	store, ok := a.Store.(interface {
		ReadCommittedKnownRead(context.Context, run.DecisionCheckpoint, run.GuardAdmissionCheckpoint) (run.KnownReadCheckpoint, bool, error)
	})
	if !ok {
		return zero, guard.ErrDenied
	}
	got, found, err := store.ReadCommittedKnownRead(ctx, cp, link)
	if err != nil || !found {
		return zero, guard.ErrUnknown
	}
	return got, nil
}
