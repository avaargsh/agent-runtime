package financeinput

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDecode(t *testing.T) {
	query := `{"semanticRelease":"finance-v1","definitionHash":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","contextProjectionDigest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","metricIds":["revenue"],"groupBy":[],"filters":{},"periodStart":"2026-10-01T00:00:00Z","periodEnd":"2026-11-01T00:00:00Z"}`
	valid := `{"schema":"data-agent.finance-query.v1","query":` + query + `}`
	got, err := Decode([]byte(valid))
	if err != nil || !json.Valid(got) || string(got) != query {
		t.Fatalf("query projection: %s %v", got, err)
	}
	for name, raw := range map[string]string{
		"routing_only":      `{"schema":"data-agent.finance-query.v1"}`,
		"wrong_schema":      `{"schema":"other","query":` + query + `}`,
		"duplicate_schema":  `{"schema":"other","schema":"data-agent.finance-query.v1","query":` + query + `}`,
		"extra_authority":   `{"schema":"data-agent.finance-query.v1","tenantId":"other","query":` + query + `}`,
		"null_query":        `{"schema":"data-agent.finance-query.v1","query":null}`,
		"empty_query":       `{"schema":"data-agent.finance-query.v1","query":{}}`,
		"extra_sql":         `{"schema":"data-agent.finance-query.v1","query":` + query[:len(query)-1] + `,"sql":"select 1"}}`,
		"duplicate_metric":  `{"schema":"data-agent.finance-query.v1","query":` + query[:len(query)-1] + `,"metricIds":["other"]}}`,
		"trailing":          valid + `{}`,
		"wrong_metric_type": strings.Replace(valid, `["revenue"]`, `"revenue"`, 1),
		"null_metric":       strings.Replace(valid, `["revenue"]`, `[null]`, 1),
		"empty_metrics":     strings.Replace(valid, `["revenue"]`, `[]`, 1),
		"null_filters":      strings.Replace(valid, `"filters":{}`, `"filters":null`, 1),
		"duplicate_filter":  strings.Replace(valid, `"filters":{}`, `"filters":{"region":"east","region":"west"}`, 1),
		"nested_filter":     strings.Replace(valid, `"filters":{}`, `"filters":{"region":{"x":1}}`, 1),
		"missing_release":   strings.Replace(valid, `"semanticRelease":"finance-v1",`, "", 1),
		"oversized":         valid + strings.Repeat(" ", 16<<10),
		"invalid_utf8":      valid + string([]byte{0xff}),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := Decode([]byte(raw)); err == nil || got != nil {
				t.Fatalf("invalid input accepted: %s %v", got, err)
			}
		})
	}
}
