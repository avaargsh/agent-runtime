package audit

import (
	"errors"
	"testing"
)

func TestClassifyFailureObservation(t *testing.T) {
	for _, tc := range []struct {
		event   EventType
		outcome Outcome
		kind    FailureObservationKind
	}{
		{EventModelRequestFailed, OutcomeFailed, FailureModelRequest},
		{EventToolCallFailed, OutcomeFailed, FailureToolCall},
		{EventPolicyDenied, OutcomeDenied, FailurePolicyDenial},
		{EventSecurityDenied, OutcomeDenied, FailureSecurityDenial},
	} {
		for _, outcome := range []Outcome{OutcomeObserved, OutcomeDispatched, OutcomeSucceeded, OutcomeFailed, OutcomeDenied, OutcomeCancelled, OutcomePending, "UNKNOWN", ""} {
			t.Run(string(tc.event)+"/"+string(outcome), func(t *testing.T) {
				got, err := ClassifyFailureObservation(tc.event, outcome)
				if outcome == tc.outcome {
					if err != nil || got != tc.kind {
						t.Fatalf("kind=%q, err=%v, want %q", got, err, tc.kind)
					}
				} else if got != "" || !errors.Is(err, ErrInvalidEvent) {
					t.Fatalf("invalid event/outcome accepted: kind=%q, err=%v", got, err)
				}
			})
		}
	}
	for _, event := range []EventType{EventRunStarted, EventModelResponseReceived, EventToolCallCompleted, EventPolicyAllowed, "", "UNKNOWN"} {
		for _, outcome := range []Outcome{OutcomeFailed, OutcomeDenied} {
			t.Run("unrelated/"+string(event)+"/"+string(outcome), func(t *testing.T) {
				got, err := ClassifyFailureObservation(event, outcome)
				if got != "" || !errors.Is(err, ErrInvalidEvent) {
					t.Fatalf("unrelated event accepted: kind=%q, err=%v", got, err)
				}
			})
		}
	}
}
