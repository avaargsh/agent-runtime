package startdispatch

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/google/uuid"
)

// FinanceStore preserves Runtime's database ownership of the finance lease,
// execution identity, and acknowledgement. No method dispatches an Activity.
type FinanceStore interface {
	ClaimFinanceRuntimeStart(context.Context, string, time.Duration) (postgres.RuntimeStartLease, bool, error)
	AcknowledgeFinanceRuntimeStart(context.Context, postgres.RuntimeStartLease) error
	ReleaseFinanceRuntimeStart(context.Context, postgres.RuntimeStartLease, time.Duration) error
	GetOrCreateTemporalTurn(context.Context, string, string, string, string, int32) (run.TemporalTurnIdentity, error)
}

// VerifiedFinanceStart is provided by the dedicated finance Temporal client.
// It returns an execution ID only after checking the finance workflow, queue,
// exact persisted lease identity and the initial server history event.
// Inspect must never submit a new Temporal start, including on not found.
type VerifiedFinanceStart interface {
	Start(context.Context, postgres.RuntimeStartLease) (string, error)
	Inspect(context.Context, postgres.RuntimeStartLease) (string, error)
}

type FinanceResult struct {
	Result
	AttemptID, TurnID string
}

// DispatchFinanceOnce is an opt-in, pre-effect step. It handles only the
// finance Outbox profile; it does not register a poll loop, schedule finance
// activities, approve queries, or mark the business Run complete.
func DispatchFinanceOnce(ctx context.Context, store FinanceStore, temporal VerifiedFinanceStart, owner string, ttl, retryDelay time.Duration) (FinanceResult, error) {
	if ctx == nil || ctx.Err() != nil || store == nil || temporal == nil || owner == "" ||
		ttl < time.Second || ttl > 10*time.Minute || retryDelay < time.Microsecond || retryDelay > time.Hour {
		return FinanceResult{}, ErrInvalidConfig
	}
	lease, found, err := store.ClaimFinanceRuntimeStart(ctx, owner, ttl)
	if err != nil || !found {
		return FinanceResult{}, err
	}
	res := FinanceResult{Result: Result{Found: true, RunID: lease.RunID}}
	work, cancel := context.WithTimeout(ctx, ttl/2)
	defer cancel()
	fail := func(cause error) (FinanceResult, error) {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		return res, errors.Join(cause, store.ReleaseFinanceRuntimeStart(cleanup, lease, retryDelay))
	}
	if lease.Attempt < 1 || lease.Attempt > 5 || lease.Owner != owner ||
		(ProbeInput{TenantID: lease.TenantID, RunID: lease.RunID, RunIntentID: lease.RunIntentID,
			RequestDigest: lease.RequestDigest, WorkflowID: lease.WorkflowID}).validate() != nil {
		return fail(ErrExecutionConflict)
	}
	var executionID string
	if lease.Attempt == 1 {
		executionID, err = temporal.Start(work, lease)
	} else {
		executionID, err = temporal.Inspect(work, lease)
	}
	if err != nil {
		return fail(err)
	}
	parsed, err := uuid.Parse(executionID)
	if err != nil || parsed.String() != executionID {
		return fail(ErrExecutionConflict)
	}
	res.ExecutionID = executionID
	id, err := store.GetOrCreateTemporalTurn(work, lease.TenantID, lease.RunID, lease.WorkflowID, executionID, 1)
	if err != nil {
		return fail(err)
	}
	if id.Validate() != nil || id.TenantID != lease.TenantID || id.RunID != lease.RunID ||
		id.WorkflowID != lease.WorkflowID || id.TemporalExecutionID != executionID ||
		id.TurnIndex != 1 || id.AttemptGeneration != 1 || id.BreakerEpoch != 1 {
		return fail(ErrExecutionConflict)
	}
	res.AttemptID, res.TurnID = id.RunAttemptID, id.TurnID
	if err := store.AcknowledgeFinanceRuntimeStart(work, lease); err != nil {
		// The identity write is durable. An uncertain/stale ACK must
		// leave the row for lease recovery, not submit another Workflow.
		return res, fmt.Errorf("persist verified finance start ACK: %w", err)
	}
	res.Delivered = true
	return res, nil
}
