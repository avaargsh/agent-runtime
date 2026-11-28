package run

// AcceptedCodingRef is a correlation envelope, distinct from the SRE
// Decision input or any permission to execute a Coding task.
type AcceptedCodingRef AcceptedDecisionRef

func (r AcceptedCodingRef) Validate() error {
	if AcceptedDecisionRef(r).Validate() != nil {
		return ErrDisposableIssueInput
	}
	return nil
}

// CodingCheckpoint stores only the accepted input digest and authority
// references. No source text, credentials, permissions or results.
type CodingCheckpoint struct {
	AcceptedCodingRef
	ExecutionID    string
	AttemptID      string
	TurnID         string
	InputDigest    string
	PolicyRevision string
	ConfigDigest   string
}
