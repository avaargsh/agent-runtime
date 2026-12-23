package guard

import (
	"context"

	"github.com/avaargsh/agent-runtime/internal/decision"
	"github.com/avaargsh/agent-runtime/internal/executionsafety"
	"github.com/avaargsh/agent-runtime/internal/run"
)

type Store interface {
	GetDecisionAuthority(context.Context, string, string, string) (run.DecisionAuthority, error)
	CommitAcceptedGuardProposal(context.Context, run.DecisionContinuationReceipt, Binding, Selection) (executionsafety.Proposal, error)
	LinkGuardOperation(context.Context, executionsafety.GuardOperationLink) (executionsafety.Proposal, error)
}

// AdmitAcceptedStep is an admission-only Runtime entry point for a trusted
// worker. No untrusted signal or HTTP client may configure the binding.
// Each invocation, including lost-ACK recovery, performs a fresh Decision
// read, verifies the persisted accepted receipt/intent, then lets Guard
// independently check current authority before recording any operation.
func AdmitAcceptedStep(ctx context.Context, store Store, verifier *decision.ContinuationClient, client *Client,
	checkpoint run.DecisionCheckpoint, binding Binding, selection Selection) (executionsafety.Proposal, error) {
	if client == nil {
		return executionsafety.Proposal{}, ErrDenied
	}
	receipt, err := freshAcceptedReceipt(ctx, store, verifier, checkpoint)
	if err != nil {
		return executionsafety.Proposal{}, err
	}
	return submitAccepted(ctx, store, client, receipt, binding, selection)
}

// AdmitAcceptedMetrics obtains the exact selector from the immutable
// Decision record instead of a fixture, caller or signal. Guard still
// independently verifies the resolved step and current authorities.
func AdmitAcceptedMetrics(ctx context.Context, store Store, verifier *decision.ContinuationClient, client *Client,
	checkpoint run.DecisionCheckpoint, binding Binding) (executionsafety.Proposal, Selection, error) {
	if client == nil {
		return executionsafety.Proposal{}, Selection{}, ErrDenied
	}
	receipt, err := freshAcceptedReceipt(ctx, store, verifier, checkpoint)
	if err != nil {
		return executionsafety.Proposal{}, Selection{}, err
	}
	selected, err := verifier.ReadMetricsSelection(ctx, receipt)
	if err != nil {
		return executionsafety.Proposal{}, Selection{}, err
	}
	selection := Selection{PlanID: selected.PlanID, StepID: selected.StepID, CapabilityID: selected.CapabilityID, CapabilityVersion: selected.CapabilityVersion, ResourceRef: selected.ResourceRef}
	proposal, err := submitAccepted(ctx, store, client, receipt, binding, selection)
	return proposal, selection, err
}

func freshAcceptedReceipt(ctx context.Context, store Store, verifier *decision.ContinuationClient, checkpoint run.DecisionCheckpoint) (run.DecisionContinuationReceipt, error) {
	var empty run.DecisionContinuationReceipt
	if store == nil || verifier == nil || checkpoint.AcceptedDecisionRef.Validate() != nil ||
		checkpoint.Phase != run.DecisionAccepted {
		return empty, ErrDenied
	}
	a, err := store.GetDecisionAuthority(ctx, checkpoint.TenantID, checkpoint.RunID, checkpoint.TurnID)
	if err != nil {
		return empty, err
	}
	if a.TenantID != checkpoint.TenantID || a.RunID != checkpoint.RunID || a.RunIntentID != checkpoint.RunIntentID ||
		a.RequestDigest != checkpoint.RequestDigest || a.WorkflowID != checkpoint.WorkflowID || a.ExecutionID != checkpoint.ExecutionID ||
		a.AttemptID != checkpoint.AttemptID || a.TurnID != checkpoint.TurnID || a.InputDigest != checkpoint.InputDigest ||
		a.PolicyRevision != checkpoint.PolicyRevision || a.ConfigDigest != checkpoint.ConfigDigest {
		return empty, ErrDenied
	}
	receipt, err := verifier.Verify(ctx, a)
	if err != nil {
		return empty, err
	}
	if receipt.DecisionID != checkpoint.DecisionID || receipt.RecordSHA256 != checkpoint.RecordSHA256 ||
		receipt.PlanHash != checkpoint.PlanHash {
		return empty, ErrDenied
	}
	return receipt, nil
}

func submitAccepted(ctx context.Context, store Store, client *Client, receipt run.DecisionContinuationReceipt, binding Binding, selection Selection) (executionsafety.Proposal, error) {
	var empty executionsafety.Proposal
	p, err := store.CommitAcceptedGuardProposal(ctx, receipt, binding, selection)
	if err != nil {
		return empty, err
	}
	link, err := client.submit(ctx, receipt, p, selection)
	if err != nil {
		return empty, err
	}
	// Persist the actual admission even if the source revokes immediately
	// after the authenticated response: this is historical evidence only.
	// No Permit or external effect can be inferred from the linked state.
	return store.LinkGuardOperation(ctx, link)
}
