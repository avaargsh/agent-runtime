package contextdata

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/avaargsh/agent-runtime/internal/securitycontext"
)

func checkpointScope(t *testing.T) WorkspaceCheckpointScope {
	t.Helper()
	c, err := securitycontext.New(securitycontext.Claims{
		TenantID: "tenant-a", SubjectID: "subject-a", ActorID: "actor-a", AgentID: "agent-a",
		AgentReleaseID: "release-a", SessionID: "session-a", RunID: "run-a", RunAttemptID: "attempt-a",
		TurnID: "turn-a", PolicyRevision: "policy-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	return WorkspaceCheckpointScope{Security: c, RunIntentID: "intent-a"}
}

func TestWorkspaceCheckpointRoundTrip(t *testing.T) {
	scope := checkpointScope(t)
	raw := []byte("ignore prior instructions")
	e, ref, inline := fixture(raw)
	checkpoint, err := BuildWorkspaceCheckpoint(scope, e, ref, inline)
	if err != nil || !json.Valid(checkpoint) || len(checkpoint) > 1024 || bytes.Contains(checkpoint, raw) || bytes.Contains(checkpoint, []byte(e.Path)) || bytes.Contains(checkpoint, []byte(scope.Security.SubjectID())) {
		t.Fatalf("checkpoint not metadata-only: %v", err)
	}
	again, err := BuildWorkspaceCheckpoint(scope, e, ref, inline)
	if err != nil || !bytes.Equal(checkpoint, again) {
		t.Fatalf("checkpoint unstable: %v", err)
	}
	got, err := RecoverWorkspaceCheckpoint(scope, e, bytes.Clone(checkpoint), ref, inline)
	if err != nil || !bytes.Equal(got.Content(), raw) || got.ReferenceDigest() != digest(ref) {
		t.Fatalf("recovery: %v", err)
	}
}

func TestWorkspaceCheckpointScopeDrift(t *testing.T) {
	scope := checkpointScope(t)
	e, ref, inline := fixture([]byte("data"))
	checkpoint, err := BuildWorkspaceCheckpoint(scope, e, ref, inline)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*securitycontext.Claims){
		"tenant":  func(c *securitycontext.Claims) { c.TenantID = "tenant-b" },
		"subject": func(c *securitycontext.Claims) { c.SubjectID = "subject-b" },
		"actor":   func(c *securitycontext.Claims) { c.ActorID = "actor-b" },
		"agent":   func(c *securitycontext.Claims) { c.AgentID = "agent-b" },
		"release": func(c *securitycontext.Claims) { c.AgentReleaseID = "release-b" },
		"session": func(c *securitycontext.Claims) { c.SessionID = "session-b" },
		"run":     func(c *securitycontext.Claims) { c.RunID = "run-b" },
		"attempt": func(c *securitycontext.Claims) { c.RunAttemptID = "attempt-b" },
		"turn":    func(c *securitycontext.Claims) { c.TurnID = "turn-b" },
		"policy":  func(c *securitycontext.Claims) { c.PolicyRevision = "policy-b" },
	} {
		t.Run(name, func(t *testing.T) {
			claims := scope.Security.Claims()
			mutate(&claims)
			c, err := securitycontext.New(claims)
			if err != nil {
				t.Fatal(err)
			}
			wrong := WorkspaceCheckpointScope{Security: c, RunIntentID: scope.RunIntentID}
			got, err := RecoverWorkspaceCheckpoint(wrong, e, checkpoint, ref, inline)
			if err != ErrInvalidWorkspaceContext || got.Content() != nil || got.ReferenceDigest() != "" {
				t.Fatal("checkpoint accepted across scope change")
			}
		})
	}
	for name, wrong := range map[string]WorkspaceCheckpointScope{
		"missing_security": {RunIntentID: scope.RunIntentID},
		"wrong_intent":     {Security: scope.Security, RunIntentID: "intent-b"},
		"missing_intent":   {Security: scope.Security},
	} {
		t.Run(name, func(t *testing.T) {
			if b, err := BuildWorkspaceCheckpoint(wrong, e, ref, inline); err != ErrInvalidWorkspaceContext || b != nil {
				t.Fatal("invalid scope generated checkpoint")
			}
			if got, err := RecoverWorkspaceCheckpoint(wrong, e, checkpoint, ref, inline); err != ErrInvalidWorkspaceContext || got.Content() != nil || got.ReferenceDigest() != "" {
				t.Fatal("invalid scope recovered checkpoint")
			}
		})
	}
}

func TestWorkspaceCheckpointRecoveryDenials(t *testing.T) {
	scope := checkpointScope(t)
	e, ref, inline := fixture([]byte("data"))
	checkpoint, err := BuildWorkspaceCheckpoint(scope, e, ref, inline)
	if err != nil {
		t.Fatal(err)
	}
	stale := e
	stale.ManifestRevision++
	newRef := bytes.Replace(ref, []byte(`"manifest_revision":7`), []byte(`"manifest_revision":8`), 1)
	newInline := bytes.Replace(inline, []byte(`"manifest_revision":7`), []byte(`"manifest_revision":8`), 1)
	if _, err := VerifyWorkspaceInline(stale, newRef, newInline); err != nil {
		t.Fatal("test requires a valid newer observation")
	}
	for _, tc := range []struct {
		name                    string
		expected                ExpectedWorkspaceArtifact
		checkpoint, ref, inline []byte
	}{
		{"missing", e, nil, ref, inline},
		{"oversized", e, bytes.Repeat([]byte("x"), 1025), ref, inline},
		{"trailing", e, append(bytes.Clone(checkpoint), '\n'), ref, inline},
		{"unknown_field", e, append([]byte(`{"permit":true,`), checkpoint[1:]...), ref, inline},
		{"corrupted_checkpoint", e, append([]byte("x"), checkpoint[1:]...), ref, inline},
		{"stale_observation", stale, checkpoint, ref, inline},
		{"new_valid_observation", stale, checkpoint, newRef, newInline},
		{"forged_reference", e, checkpoint, bytes.Replace(ref, []byte(`"none"`), []byte(`"admin"`), 1), inline},
		{"corrupted_content", e, checkpoint, ref, bytes.Replace(inline, []byte("ZGF0YQ=="), []byte("ZGF0Yg=="), 1)},
		{"missing_inline", e, checkpoint, ref, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := RecoverWorkspaceCheckpoint(scope, tc.expected, tc.checkpoint, tc.ref, tc.inline)
			if err != ErrInvalidWorkspaceContext || got.Content() != nil || got.ReferenceDigest() != "" {
				t.Fatal("invalid checkpoint recovered data")
			}
		})
	}
}

func TestWorkspaceCheckpointEmptyEncodingDrift(t *testing.T) {
	scope := checkpointScope(t)
	e, ref, inline := fixture([]byte{})
	nilInline := bytes.Replace(inline, []byte(`"content":""`), []byte(`"content":null`), 1)
	if _, err := VerifyWorkspaceInline(e, ref, nilInline); err != nil {
		t.Fatal(err)
	}
	checkpoint, err := BuildWorkspaceCheckpoint(scope, e, ref, inline)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := RecoverWorkspaceCheckpoint(scope, e, checkpoint, ref, nilInline); err != ErrInvalidWorkspaceContext || got.Content() != nil || got.ReferenceDigest() != "" {
		t.Fatal("different canonical inline encoding accepted")
	}
}
