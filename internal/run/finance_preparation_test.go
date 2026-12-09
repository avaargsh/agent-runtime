package run

import (
	"strings"
	"testing"
)

func TestFinancePreparationReceiptMatches(t *testing.T) {
	ref := AcceptedDecisionRef{TenantID: "tenant", RunID: "11111111-1111-4111-8111-111111111111",
		RunIntentID: "22222222-2222-4222-8222-222222222222", RequestDigest: "sha256:" + strings.Repeat("a", 64)}
	ref.WorkflowID = ACPWorkflowPrefix + ref.RunID
	const execution = "33333333-3333-4333-8333-333333333333"
	turn := TemporalTurnIdentity{TenantID: ref.TenantID, RunID: ref.RunID, WorkflowID: ref.WorkflowID,
		TemporalExecutionID: execution, RunAttemptID: "44444444-4444-4444-8444-444444444444",
		TurnID: "55555555-5555-4555-8555-555555555555", TurnIndex: 1, AttemptGeneration: 1, BreakerEpoch: 1}
	turn.InvocationID = turn.TurnID
	if !(FinancePreparationReceipt{Turn: turn}).Matches(ref, execution) {
		t.Fatal("exact receipt rejected")
	}
	for name, change := range map[string]func(*TemporalTurnIdentity){
		"tenant":     func(t *TemporalTurnIdentity) { t.TenantID = "other" },
		"execution":  func(t *TemporalTurnIdentity) { t.TemporalExecutionID = t.RunID },
		"generation": func(t *TemporalTurnIdentity) { t.AttemptGeneration = 2 },
		"epoch":      func(t *TemporalTurnIdentity) { t.BreakerEpoch = 2 },
		"turn":       func(t *TemporalTurnIdentity) { t.TurnIndex = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := turn
			change(&bad)
			if (FinancePreparationReceipt{Turn: bad}).Matches(ref, execution) {
				t.Fatal("mismatched receipt accepted")
			}
		})
	}
}
