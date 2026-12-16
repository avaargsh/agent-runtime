package recovery

import "testing"

// Every known Guard state must preserve the distinction between resubmitting
// an immutable HTTP intent, querying an existing operation, and continuing
// the workflow. A receipt flag cannot override a non-success state.
func TestGuardRecoveryContractMatrix(t *testing.T) {
	cases := []struct {
		state       OperationState
		unverified  NextStep
		verified    NextStep
		sameRequest EnsureDecision
	}{
		{StateRequested, StepWait, StepWait, EnsureResubmit},
		{StateWaitingApproval, StepWait, StepWait, EnsureResubmit},
		{StateAuthorized, StepWait, StepWait, EnsureResubmit},
		{StateClaimed, StepWait, StepWait, EnsureQueryOnly},
		{StateDispatching, StepWait, StepWait, EnsureQueryOnly},
		{StateUnknown, StepReconcile, StepReconcile, EnsureQueryOnly},
		{StateReconciling, StepReconcile, StepReconcile, EnsureQueryOnly},
		{StateManualReview, StepManualReview, StepManualReview, EnsureQueryOnly},
		{StateSucceeded, StepReconcile, StepContinue, EnsureQueryOnly},
		{StateFailedConfirmed, StepStop, StepStop, EnsureReject},
		{StateRejected, StepStop, StepStop, EnsureReject},
		{StateDenied, StepStop, StepStop, EnsureReject},
		{StateExpired, StepStop, StepStop, EnsureReject},
		{StateCancelled, StepStop, StepStop, EnsureReject},
		{OperationState("FUTURE_STATE"), StepStop, StepStop, EnsureReject},
		{OperationState(""), StepStop, StepStop, EnsureReject},
	}
	for _, tc := range cases {
		t.Run(string(tc.state), func(t *testing.T) {
			if got := GuardOperationNextStep(tc.state, false); got != tc.unverified {
				t.Fatalf("unverified receipt: got %q, want %q", got, tc.unverified)
			}
			if got := GuardOperationNextStep(tc.state, true); got != tc.verified {
				t.Fatalf("verified receipt: got %q, want %q", got, tc.verified)
			}
			original := EnsureRecord{Key: "guard-key", RequestDigest: "sha256:original", State: tc.state}
			same := EnsureRequest{Key: original.Key, RequestDigest: original.RequestDigest}
			if got := DecideEnsureRetry(original, same); got != tc.sameRequest {
				t.Fatalf("same request: got %q, want %q", got, tc.sameRequest)
			}
			for _, candidate := range []EnsureRequest{
				{Key: "other-key", RequestDigest: original.RequestDigest},
				{Key: original.Key, RequestDigest: "sha256:other"},
				{Key: "", RequestDigest: original.RequestDigest},
				{Key: original.Key, RequestDigest: ""},
			} {
				if got := DecideEnsureRetry(original, candidate); got != EnsureReject {
					t.Fatalf("changed request %+v: got %q, want REJECT", candidate, got)
				}
			}
			for _, missing := range []EnsureRecord{
				{RequestDigest: original.RequestDigest, State: tc.state},
				{Key: original.Key, State: tc.state},
			} {
				candidate := EnsureRequest{Key: missing.Key, RequestDigest: missing.RequestDigest}
				if got := DecideEnsureRetry(missing, candidate); got != EnsureReject {
					t.Fatalf("missing durable correlation %+v: got %q, want REJECT", missing, got)
				}
			}
		})
	}
}
