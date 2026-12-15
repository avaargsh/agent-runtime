package activities

import (
	"context"
	"errors"

	"github.com/avaargsh/agent-runtime/internal/run"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/temporal"
)

const (
	MetadataPreparationWorkflow = "AcceptedMetadataDecisionV1"
	MetadataPreparationQueue    = "runtime-metadata-decision-development-v1"
)

type MetadataCheckpointStore interface {
	PrepareAcceptedMetadataDecision(context.Context, run.AcceptedDecisionRef, string) (run.DecisionCheckpoint, error)
}

type MetadataDecisionPreparation struct {
	Store MetadataCheckpointStore
}

// PrepareAcceptedMetadataDecision is a development-only Activity candidate.
// Only a worker trusted to receive tasks from its pinned Temporal namespace
// may register it. Workflow type and queue are correlation fences, not a
// substitute for namespace authentication or authorization. No raw input is
// carried in history; the store resolves the immutable Run. No continuation,
// authority publication, tool call, or protected effect is authorized here.
func (a *MetadataDecisionPreparation) PrepareAcceptedMetadataDecision(ctx context.Context, ref run.AcceptedDecisionRef) (run.DecisionCheckpoint, error) {
	deny := func() (run.DecisionCheckpoint, error) {
		return run.DecisionCheckpoint{}, temporal.NewNonRetryableApplicationError("metadata preparation denied", "METADATA_PREPARATION_DENIED", nil)
	}
	if a == nil || a.Store == nil || ctx == nil || ref.Validate() != nil || !activity.IsActivity(ctx) {
		return deny()
	}
	if err := ctx.Err(); err != nil {
		return run.DecisionCheckpoint{}, err
	}
	info := activity.GetInfo(ctx)
	if info.WorkflowExecution.ID != ref.WorkflowID || info.WorkflowExecution.RunID == "" || info.WorkflowType == nil ||
		info.WorkflowType.Name != MetadataPreparationWorkflow || info.TaskQueue != MetadataPreparationQueue {
		return deny()
	}
	checkpoint, err := a.Store.PrepareAcceptedMetadataDecision(ctx, ref, info.WorkflowExecution.RunID)
	if err != nil {
		if errors.Is(err, run.ErrRepositoryUnavailable) {
			return run.DecisionCheckpoint{}, run.ErrRepositoryUnavailable
		}
		return deny()
	}
	if checkpoint.AcceptedDecisionRef != ref || checkpoint.ExecutionID != info.WorkflowExecution.RunID || checkpoint.Phase != run.DecisionWaitingAuthority ||
		checkpoint.AttemptID == "" || checkpoint.TurnID == "" || checkpoint.InputDigest == "" || checkpoint.PolicyRevision == "" || checkpoint.ConfigDigest == "" ||
		checkpoint.DecisionID != "" || checkpoint.RecordSHA256 != "" || checkpoint.PlanHash != "" {
		return deny()
	}
	return checkpoint, nil
}
