package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/avaargsh/agent-runtime/internal/executionsafety"
	"github.com/avaargsh/agent-runtime/internal/guard"
	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/jackc/pgx/v5"
)

// CommitAcceptedGuardProposal is limited to the first immutable SRE Decision
// turn. The trusted adapter must have freshly verified the Decision over mTLS;
// the exact previously accepted receipt, current Run/breaker and first Turn
// are independently checked under the canonical Run lock. No remote call is
// made in this transaction. Existing TurnIntent correction, Proposal CAS and
// audit logic remain authoritative. This commits admission intent only.
func (s *Store) CommitAcceptedGuardProposal(ctx context.Context, receipt run.DecisionContinuationReceipt, binding guard.Binding, selection guard.Selection) (executionsafety.Proposal, error) {
	var empty executionsafety.Proposal
	proposal, key, err := binding.Proposal(receipt, selection)
	if err != nil {
		return empty, err
	}
	rel, err := s.checkpointRelations()
	if err != nil {
		return empty, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return empty, run.ErrRepositoryUnavailable
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	a := receipt.Authority
	current, err := readDecisionAuthority(ctx, tx, rel, a.TenantID, a.RunID, a.TurnID, true)
	if err != nil {
		return empty, err
	}
	if current != a {
		return empty, guard.ErrDenied
	}
	schema := s.pool.Config().ConnConfig.RuntimeParams["search_path"]
	if schema == "" {
		schema = "public"
	}
	table := pgx.Identifier{schema, "runtime_decision_acceptances"}.Sanitize()
	var raw, input []byte
	var later bool
	err = tx.QueryRow(ctx, fmt.Sprintf(`SELECT d.receipt, r.input, EXISTS(SELECT 1 FROM %s t
       WHERE t.tenant_id=$1 AND t.run_id=$2::uuid AND t.turn_index>1)
       FROM %s d JOIN %s r ON r.run_id=d.run_id AND r.tenant_id=d.tenant_id WHERE d.tenant_id=$1 AND d.run_id=$2::uuid AND d.turn_id=$3::uuid`, rel.turns, table, rel.runs), a.TenantID, a.RunID, a.TurnID).Scan(&raw, &input, &later)
	if err != nil {
		return empty, run.ErrDecisionPreparationDenied
	}
	var persisted run.DecisionContinuationReceipt
	var sre run.SREDecisionInput
	if later || json.Unmarshal(input, &sre) != nil || sre.Service != selection.ResourceRef || json.Unmarshal(raw, &persisted) != nil || persisted.Validate() != nil || persisted != receipt {
		return empty, guard.ErrDenied
	}
	// The canonical SRE input was already validated and bound to the first
	// committed Turn. Only that immutable first revision may enter this
	// path; any existing correction or incomplete intent blocks submission.
	intent := TurnIntent{TenantID: a.TenantID, RunID: a.RunID, TurnID: a.TurnID, Revision: 1, Complete: true}
	if err := createTurnIntentTx(ctx, tx, intent); err != nil {
		return empty, err
	}
	policyJSON, err := json.Marshal(proposal.ToolPolicy)
	if err != nil {
		return empty, err
	}
	if err := createProposalTx(ctx, tx, proposal, policyJSON); err != nil {
		return empty, err
	}
	saved, err := loadProposal(ctx, tx, a.TenantID, proposal.ID, true)
	if err != nil {
		return empty, err
	}
	now := time.Now().UTC()
	if saved.State == executionsafety.ProposalProposed {
		next, err := saved.Prepare(intent.Revision, true)
		if err != nil {
			return empty, err
		}
		if err := persistProposal(ctx, tx, saved, next, now); err != nil {
			return empty, err
		}
		if err := appendProposalEvent(ctx, tx, "ToolProposalPrepared", next, now); err != nil {
			return empty, err
		}
		saved = next
	}
	next, err := saved.AuthorizeCommit(executionsafety.CommitConditions{
		CurrentIntentRevision: 1, IntentComplete: true, CapabilityAllowed: true, RuntimeAdmissionAllowed: true,
		GuardSubmissionKey: key, ActionRequestDigest: proposal.ActionRequestDigest,
	})
	if err != nil {
		return empty, err
	}
	if saved.Version != next.Version {
		if err := persistProposal(ctx, tx, saved, next, now); err != nil {
			return empty, err
		}
		if err := appendProposalEvent(ctx, tx, "ProposalCommitAuthorized", next, now); err != nil {
			return empty, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return empty, run.ErrRepositoryUnavailable
	}
	return next, nil
}
