package run

import (
	"strings"
	"testing"
)

func TestMetadataDecisionAuthorityProtocolIsolation(t *testing.T) {
	const runID = "11111111-1111-4111-8111-111111111111"
	const turnID = "22222222-2222-4222-8222-222222222222"
	digest, err := DigestMetadataDecisionInput([]byte(metadataFixture))
	if err != nil {
		t.Fatal(err)
	}
	a := MetadataDecisionAuthority{SchemaVersion: MetadataDecisionAuthoritySchema, TenantID: "tenant-1", RunID: runID, RunIntentID: runID, RequestDigest: "sha256:" + strings.Repeat("a", 64), WorkflowID: ACPWorkflowPrefix + runID, ExecutionID: turnID, AttemptID: turnID, TurnID: turnID, InvocationID: turnID, AgentID: "agent-1", AgentReleaseID: "release-1", SessionID: "session-1", ProjectID: "project-1", SubjectID: "subject-1", ActorID: "subject-1", PolicyRevision: "policy-1", ConfigDigest: "sha256:" + strings.Repeat("b", 64), InputDigest: digest, Phase: DecisionWaitingAuthority, Status: string(StatusRunning), BreakerState: "CLOSED", BreakerEpoch: 1, BreakerVersion: 1}
	if err := a.Validate(); err != nil {
		t.Fatal(err)
	}
	if DecisionAuthority(a).Validate() == nil {
		t.Fatal("SRE validator accepted metadata protocol")
	}
	for _, tc := range []struct {
		name string
		edit func(*MetadataDecisionAuthority)
	}{
		{"SRE schema", func(a *MetadataDecisionAuthority) { a.SchemaVersion = DecisionAuthoritySchema }},
		{"other actor", func(a *MetadataDecisionAuthority) { a.ActorID = "other" }},
		{"other phase", func(a *MetadataDecisionAuthority) { a.Phase = DecisionAccepted }},
		{"later epoch", func(a *MetadataDecisionAuthority) { a.BreakerEpoch = 2 }},
		{"later version", func(a *MetadataDecisionAuthority) { a.BreakerVersion = 2 }},
		{"open breaker", func(a *MetadataDecisionAuthority) { a.BreakerState = "OPEN" }},
		{"wrong invocation", func(a *MetadataDecisionAuthority) { a.InvocationID = runID }},
		{"invalid digest", func(a *MetadataDecisionAuthority) { a.InputDigest = "invalid" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := a
			tc.edit(&bad)
			if bad.Validate() == nil {
				t.Fatal("accepted invalid metadata observation")
			}
		})
	}
}
