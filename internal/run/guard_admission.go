package run

import (
	"regexp"

	"github.com/google/uuid"
)

const GuardAdmissionLinked = "GUARD_ADMISSION_LINKED"

var guardProposalRef = regexp.MustCompile(`^decision-step-[0-9a-f]{64}$`)

// GuardAdmissionCheckpoint is a historical admission projection, not a
// Permit, dispatch authorization, or business result.
type GuardAdmissionCheckpoint struct {
	RunID, AttemptID, TurnID, DecisionID, PlanHash, StepID, ProposalID, OperationID, Phase string
}

func (g GuardAdmissionCheckpoint) Matches(cp DecisionCheckpoint) bool {
	op, err := uuid.Parse(g.OperationID)
	return err == nil && op != uuid.Nil && op.String() == g.OperationID && g.Phase == GuardAdmissionLinked &&
		g.RunID == cp.RunID && g.AttemptID == cp.AttemptID && g.TurnID == cp.TurnID && g.DecisionID == cp.DecisionID && g.PlanHash == cp.PlanHash &&
		guardProposalRef.MatchString(g.ProposalID) && decisionService.MatchString(g.StepID)
}
