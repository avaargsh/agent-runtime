package run

const (
	FinancePreparationWorkflow = "FinancePreparationV1"
	FinancePreparationQueue    = "runtime-finance-preparation-development-v1"
	FinancePreparationActivity = "CheckFinancePreparation"
)

// FinancePreparationReceipt is a reference-only observation. It is neither
// an authorization permit nor a business result. No query or principal data
// may cross into Temporal history through this receipt.
type FinancePreparationReceipt struct {
	Turn TemporalTurnIdentity
}

func (r FinancePreparationReceipt) Matches(ref AcceptedDecisionRef, executionID string) bool {
	t := r.Turn
	return t.Validate() == nil && t.TenantID == ref.TenantID && t.RunID == ref.RunID &&
		t.WorkflowID == ref.WorkflowID && t.TemporalExecutionID == executionID &&
		t.TurnIndex == 1 && t.AttemptGeneration == 1 && t.BreakerEpoch == 1
}
