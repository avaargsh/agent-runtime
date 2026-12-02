package run

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
)

const (
	disposableIssueKind     = "github.issue.fix.v1"
	disposableIssueURL      = "https://github.com/avaargsh/tmp/issues/1"
	disposableIssueBaseline = "c40b13960956eab74c5061e1cac8887194a70d3f"
)

var (
	ErrDisposableIssueInput = errors.New("invalid disposable Coding Issue input")
	issueDigest             = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// DisposableIssueInput is the projection of an immutable ACP Issue input
// for the single isolated fixture. It grants no permission, interprets no
// free text and does not replace the source request digest or a Guard permit.
type DisposableIssueInput struct {
	Kind                   string `json:"kind"`
	IssueURL               string `json:"issue_url"`
	IssueSnapshotDigest    string `json:"issue_snapshot_digest"`
	TargetBranch           string `json:"target_branch"`
	ExperimentBaselineSHA  string `json:"experiment_baseline_sha"`
	IntegrationBaselineSHA string `json:"integration_baseline_sha"`
	AcceptanceRulesDigest  string `json:"acceptance_rules_digest"`
	Budget                 struct {
		MaxTokens         int64 `json:"max_tokens"`
		MaxRuntimeSeconds int64 `json:"max_runtime_seconds"`
		MaxSandboxSeconds int64 `json:"max_sandbox_seconds"`
	} `json:"budget"`
}

// DecodeDisposableIssueInput accepts the versioned ACP wire object after
// JSONB normalization, not arbitrary URLs, branch names, or SRE inputs.
func DecodeDisposableIssueInput(raw []byte) (DisposableIssueInput, string, error) {
	var input DisposableIssueInput
	if len(raw) == 0 || len(raw) > 4096 {
		return input, "", ErrDisposableIssueInput
	}
	fields, err := exactIssueObject(raw, "kind", "issue_url", "issue_snapshot_digest", "target_branch",
		"experiment_baseline_sha", "integration_baseline_sha", "acceptance_rules_digest", "budget")
	if err != nil {
		return input, "", err
	}
	if _, err := exactIssueObject(fields["budget"], "max_tokens", "max_runtime_seconds", "max_sandbox_seconds"); err != nil {
		return input, "", err
	}
	if err := json.Unmarshal(raw, &input); err != nil ||
		input.Kind != disposableIssueKind || input.IssueURL != disposableIssueURL ||
		input.TargetBranch != "main" || input.ExperimentBaselineSHA != disposableIssueBaseline ||
		input.IntegrationBaselineSHA != disposableIssueBaseline ||
		!issueDigest.MatchString(input.IssueSnapshotDigest) || !issueDigest.MatchString(input.AcceptanceRulesDigest) ||
		input.Budget.MaxTokens <= 0 || input.Budget.MaxTokens > 1000 ||
		input.Budget.MaxRuntimeSeconds <= 0 || input.Budget.MaxRuntimeSeconds > 600 ||
		input.Budget.MaxSandboxSeconds <= 0 || input.Budget.MaxSandboxSeconds > 300 ||
		input.Budget.MaxSandboxSeconds > input.Budget.MaxRuntimeSeconds {
		return DisposableIssueInput{}, "", ErrDisposableIssueInput
	}
	canonical, err := json.Marshal(input)
	if err != nil {
		return DisposableIssueInput{}, "", ErrDisposableIssueInput
	}
	// Separate the typed projection digest from ACP's immutable request hash.
	sum := sha256.Sum256(append([]byte("runtime/disposable-coding-input/v1\x00"), canonical...))
	return input, "sha256:" + hex.EncodeToString(sum[:]), nil
}

func exactIssueObject(raw []byte, keys ...string) (map[string]json.RawMessage, error) {
	allowed := make(map[string]bool, len(keys))
	for _, key := range keys {
		allowed[key] = true
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return nil, ErrDisposableIssueInput
	}
	out := make(map[string]json.RawMessage, len(keys))
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok || !allowed[key] || out[key] != nil {
			return nil, ErrDisposableIssueInput
		}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return nil, ErrDisposableIssueInput
		}
		out[key] = value
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') || len(out) != len(keys) {
		return nil, ErrDisposableIssueInput
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing data", ErrDisposableIssueInput)
	}
	return out, nil
}
