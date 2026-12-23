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
