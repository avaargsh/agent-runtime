package audit

// FailureObservationKind describes an audit observation, not a root-cause
// diagnosis or the final disposition of an external effect.
type FailureObservationKind string

const (
	FailureModelRequest   FailureObservationKind = "MODEL_REQUEST_FAILURE"
	FailureToolCall       FailureObservationKind = "TOOL_CALL_FAILURE"
	FailurePolicyDenial   FailureObservationKind = "POLICY_DENIAL"
	FailureSecurityDenial FailureObservationKind = "SECURITY_DENIAL"
)

// ClassifyFailureObservation accepts only matching failure/denial pairs from
// the existing audit vocabulary. It is a structural classifier only: the
// caller must authenticate the source, verify the exact persisted event and
// recheck current scope independently. A tool failure does not prove that an
// effect failed or never executed; UNKNOWN remains with the effect owner.
// This function grants no permission to retry, execute or publish.
func ClassifyFailureObservation(event EventType, outcome Outcome) (FailureObservationKind, error) {
	switch event {
	case EventModelRequestFailed:
		if outcome == OutcomeFailed {
			return FailureModelRequest, nil
		}
	case EventToolCallFailed:
		if outcome == OutcomeFailed {
			return FailureToolCall, nil
		}
	case EventPolicyDenied:
		if outcome == OutcomeDenied {
			return FailurePolicyDenial, nil
		}
	case EventSecurityDenied:
		if outcome == OutcomeDenied {
			return FailureSecurityDenial, nil
		}
	}
	return "", ErrInvalidEvent
}
