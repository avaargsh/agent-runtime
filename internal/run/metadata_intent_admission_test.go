package run

import (
	"errors"
	"strings"
	"testing"
)

func TestMetadataIntentRawAdmission(t *testing.T) {
	request := IntentStartRequest{TenantID: "tenant-1", RunIntentID: "11111111-1111-4111-8111-111111111111", RequestDigest: "sha256:" + strings.Repeat("a", 64), AgentID: "agent-1", AgentReleaseID: "release-1", SessionID: "session-1"}
	request.Input = []byte(metadataFixture)
	if err := request.Validate(); err != nil {
		t.Fatal(err)
	}
	canonical, err := CanonicalIntentInput(request.Input)
	if err != nil {
		t.Fatal(err)
	}
	original, err := DigestMetadataDecisionInput(request.Input)
	if err != nil {
		t.Fatal(err)
	}
	normalized, err := DigestMetadataDecisionInput(canonical)
	if err != nil || normalized != original {
		t.Fatal("canonicalization changed input commitment")
	}
	for name, raw := range map[string]string{
		"nested duplicate":            strings.Replace(metadataFixture, `"dataset_urn":`, `"dataset_urn":"urn:li:dataset:(other)","dataset_urn":`, 1),
		"shadowed metadata objective": strings.Replace(metadataFixture, `"objective":"datahub_lineage_capture"`, `"objective":"datahub_lineage_capture","objective":"other"`, 1),
		"escaped duplicate objective": strings.Replace(metadataFixture, `"objective":`, `"objectiv\u0065":"other","objective":`, 1),
		"unsupported argument":        strings.Replace(metadataFixture, `"arguments":{`, `"arguments":{"token":"secret",`, 1),
		"wrong digest":                strings.Replace(metadataFixture, strings.Repeat("b", 64), strings.Repeat("B", 64), 1),
		"malformed surrogate":         strings.Replace(metadataFixture, "销售", `\ud800`, 1),
		"oversized metadata":          strings.Repeat(" ", 16385) + metadataFixture,
	} {
		t.Run(name, func(t *testing.T) {
			bad := request
			bad.Input = []byte(raw)
			if !errors.Is(bad.Validate(), ErrInvalidRequest) {
				t.Fatal("create boundary accepted invalid raw metadata")
			}
			if got, err := CanonicalIntentInput(bad.Input); err == nil || got != nil {
				t.Fatal("storage boundary normalized invalid raw metadata")
			}
		})
	}
}

func TestNonMetadataIntentAdmissionPreservesExistingShape(t *testing.T) {
	for _, raw := range []string{`{"message":"hello"}`, `{"objective":"sre_incident_triage","service":"api","signal":"errors"}`, `{"objective":null}`, `{}`} {
		want, err := canonicalObject([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		got, err := CanonicalIntentInput([]byte(raw))
		if err != nil || string(got) != string(want) {
			t.Fatalf("changed legacy input: %v", err)
		}
	}
}
