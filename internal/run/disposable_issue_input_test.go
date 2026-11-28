package run

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const acceptedIssueFixture = `{"kind":"github.issue.fix.v1","issue_url":"https://github.com/avaargsh/tmp/issues/1","issue_snapshot_digest":"sha256:1dbe66a090f87fe6e19af59c00956346b6bfeed8907c31cfe58eb6196addfaad","target_branch":"main","experiment_baseline_sha":"c40b13960956eab74c5061e1cac8887194a70d3f","integration_baseline_sha":"c40b13960956eab74c5061e1cac8887194a70d3f","acceptance_rules_digest":"sha256:3333333333333333333333333333333333333333333333333333333333333333","budget":{"max_tokens":1000,"max_runtime_seconds":600,"max_sandbox_seconds":300}}`

func TestDisposableIssueInputCanonicalProjection(t *testing.T) {
	input, digest, err := DecodeDisposableIssueInput([]byte(acceptedIssueFixture))
	if err != nil || input.IssueURL != disposableIssueURL || input.Budget.MaxSandboxSeconds != 300 || !issueDigest.MatchString(digest) {
		t.Fatalf("valid ACP Issue projection failed: %v", err)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(acceptedIssueFixture), &obj); err != nil {
		t.Fatal(err)
	}
	normalized, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got, reordered, err := DecodeDisposableIssueInput(normalized)
	if err != nil || got != input || reordered != digest {
		t.Fatalf("JSONB-style normalization changed the typed projection: %v", err)
	}
	_, changed, err := DecodeDisposableIssueInput([]byte(strings.Replace(acceptedIssueFixture, `"max_tokens":1000`, `"max_tokens":999`, 1)))
	if err != nil || changed == digest {
		t.Fatalf("typed projection failed to bind budget: %v", err)
	}
}

func TestDisposableIssueInputRejectsUnboundOrAmbiguousInput(t *testing.T) {
	for _, tc := range []struct{ name, from, to string }{
		{"other task version", "github.issue.fix.v1", "github.issue.fix.v2"},
		{"wrong repo", "/avaargsh/tmp/", "/avaargsh/agent-runtime/"},
		{"wrong issue", "/issues/1", "/issues/2"},
		{"wrong branch", `"target_branch":"main"`, `"target_branch":"test"`},
		{"moved baseline", disposableIssueBaseline, strings.Repeat("0", 40)},
		{"malformed digest", "sha256:1dbe", "sha256:XDbe"},
		{"duplicate top", `"kind":`, `"kind":"github.issue.fix.v1","kind":`},
		{"duplicate budget", `"max_tokens":`, `"max_tokens":1,"max_tokens":`},
		{"trailing value", `}}`, `}} {}`},
		{"unknown top", `"budget":`, `"unexpected":false,"budget":`},
		{"unknown budget", `"max_tokens":`, `"extra":true,"max_tokens":`},
		{"missing budget key", `"max_tokens":1000,`, ""},
		{"token budget increase", `"max_tokens":1000`, `"max_tokens":1001`},
		{"sandbox over runtime", `"max_runtime_seconds":600`, `"max_runtime_seconds":299`},
		{"null numeric value", `"max_tokens":1000`, `"max_tokens":null`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := strings.Replace(acceptedIssueFixture, tc.from, tc.to, 1)
			if raw == acceptedIssueFixture {
				t.Fatal("fixture did not exercise the negative case")
			}
			got, digest, err := DecodeDisposableIssueInput([]byte(raw))
			if !errors.Is(err, ErrDisposableIssueInput) || got != (DisposableIssueInput{}) || digest != "" {
				t.Fatalf("invalid input projected data: %v", err)
			}
		})
	}
	if _, _, err := DecodeDisposableIssueInput([]byte(`{"objective":"sre_incident_triage","service":"payments","signal":"latency"}`)); !errors.Is(err, ErrDisposableIssueInput) {
		t.Fatalf("SRE input crossed Coding contract: %v", err)
	}
}
