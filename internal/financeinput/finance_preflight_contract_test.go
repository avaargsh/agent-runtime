package financeinput

import (
	"bytes"
	"testing"
)

// Shape reviewed against Data Agent QueryIntent at
// 6f192cf9e4486af7b399a57609b7ff55879bfbdb:semantic/query_preflight.go
// (blob 2098fa869b34015557e10e8877fa19d0d4e33f24). The metric selection
// follows its preflightFixture; digest values here are synthetic, not grants.
func TestDataAgentPreflightShapePreservesInput(t *testing.T) {
	query := []byte(`{"semanticRelease":"finance_v1","definitionHash":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","contextProjectionDigest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","metricIds":["net_revenue","total_cost"],"groupBy":["month"],"filters":{"region":"east"},"periodStart":"2026-10-01T00:00:00Z","periodEnd":"2026-11-01T00:00:00Z"}`)
	raw := append([]byte(`{"schema":"data-agent.finance-query.v1","query":`), query...)
	raw = append(raw, '}')
	original := bytes.Clone(raw)
	got, err := Decode(raw)
	if err != nil || !bytes.Equal(got, query) {
		t.Fatalf("typed query changed or rejected: %v", err)
	}
	got[0] = ' '
	if !bytes.Equal(raw, original) {
		t.Fatal("projection mutated durable input")
	}
	again, err := Decode(raw)
	if err != nil || !bytes.Equal(again, query) {
		t.Fatalf("repeated projection changed: %v", err)
	}
	for i := range raw {
		raw[i] = ' '
	}
	if !bytes.Equal(again, query) {
		t.Fatal("projection aliases caller input")
	}
}

func TestEnterpriseQuestionIsNotTypedFinanceInput(t *testing.T) {
	for _, raw := range []string{
		`{"question":"Compare revenue and cost","mode":"structured","include_evidence":true,"include_lineage":true}`,
		`{"schema":"data-agent.finance-query.v1","query":{"question":"Compare revenue and cost","mode":"structured","include_evidence":true,"include_lineage":true}}`,
	} {
		if got, err := Decode([]byte(raw)); err == nil || got != nil {
			t.Fatal("unresolved enterprise question accepted as typed finance input")
		}
	}
}
