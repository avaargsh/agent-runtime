package postgres

import "testing"

func TestNormalizeCodingCheckPreservesLiterals(t *testing.T) {
	const expected = "request_digest~'^sha256:[0-9a-f]{64}$'"
	if got := normalizeCodingCheckExpression("((request_digest ~ '^sha256:[0-9a-f]{64}$'::text))"); got != expected {
		t.Fatalf("canonical predicate: got %q, want %q", got, expected)
	}
	for _, source := range []string{
		"(request_digest ~ '^sha256:[0-9a-f()]{64}$'::text)",
		"(request_digest ~ '^sha256:[0-9a-f ]{64}$'::text)",
		"(request_digest ~ '^sha256:[0-9a-f::text]{64}$'::text)",
	} {
		if got := normalizeCodingCheckExpression(source); got == expected {
			t.Errorf("altered literal incorrectly matched: %q", source)
		}
	}
	const workflow = "workflow_id='agent-run/v1/'||run_id"
	if got := normalizeCodingCheckExpression("(workflow_id = ('agent-run/v1/'::text || (run_id)::text))"); got != workflow {
		t.Fatalf("canonical workflow predicate: got %q, want %q", got, workflow)
	}
	if got := normalizeCodingCheckExpression("(workflow_id = ('agent-run/v1/ '::text || (run_id)::text))"); got == workflow {
		t.Fatal("altered workflow prefix incorrectly matched")
	}
}
