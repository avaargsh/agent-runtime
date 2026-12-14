package contextdata

import (
	"bytes"
	"encoding/json"

	"github.com/avaargsh/agent-runtime/internal/securitycontext"
)

const maxWorkspaceCheckpointBytes = 1024

// WorkspaceCheckpointScope binds the current trusted Runtime security context
// to its independently resolved admitted RunIntent. The caller must establish
// this binding and authorize the current ACP observation outside this package.
// A different attempt, turn, release or policy requires a new checkpoint.
type WorkspaceCheckpointScope struct {
	Security    securitycontext.Context
	RunIntentID string
}

// workspaceCheckpointWire contains correlation digests only. It is not a
// signature, permission, freshness proof or replacement for trusted storage.
type workspaceCheckpointWire struct {
	Version         int    `json:"version"`
	ScopeDigest     string `json:"scope_digest"`
	ReferenceDigest string `json:"reference_digest"`
	InlineDigest    string `json:"inline_digest"`
}

// ValidateWorkspaceCheckpointRecord validates only the canonical metadata
// representation before storage or recovery. A well-formed digest is not
// proof of authenticity, authority or correspondence to a current artifact.
func ValidateWorkspaceCheckpointRecord(record []byte) error {
	if len(record) == 0 || len(record) > maxWorkspaceCheckpointBytes {
		return ErrInvalidWorkspaceContext
	}
	var wire workspaceCheckpointWire
	if err := json.Unmarshal(record, &wire); err != nil || wire.Version != 1 ||
		!validDigest(wire.ScopeDigest) || !validDigest(wire.ReferenceDigest) || !validDigest(wire.InlineDigest) {
		return ErrInvalidWorkspaceContext
	}
	canonical, err := json.Marshal(wire)
	if err != nil || !bytes.Equal(canonical, record) {
		return ErrInvalidWorkspaceContext
	}
	return nil
}

// BuildWorkspaceCheckpoint validates the current pair and returns canonical
// metadata suitable for a trusted, independently scoped durable store. It
// does not persist the record or grant access to the content.
func BuildWorkspaceCheckpoint(scope WorkspaceCheckpointScope, expected ExpectedWorkspaceArtifact, reference, inline []byte) ([]byte, error) {
	wire, _, err := verifyWorkspaceCheckpoint(scope, expected, reference, inline)
	return wire, err
}

// RecoverWorkspaceCheckpoint requires a trusted stored checkpoint and a fresh,
// independently authorized expected artifact and wire pair. It never derives
// selectors or authority from checkpoint bytes. A changed observation cannot
// silently replace the original. This is same-attempt recovery only.
func RecoverWorkspaceCheckpoint(scope WorkspaceCheckpointScope, expected ExpectedWorkspaceArtifact, checkpoint, reference, inline []byte) (VerifiedWorkspaceInline, error) {
	if ValidateWorkspaceCheckpointRecord(checkpoint) != nil {
		return VerifiedWorkspaceInline{}, ErrInvalidWorkspaceContext
	}
	wire, verified, err := verifyWorkspaceCheckpoint(scope, expected, reference, inline)
	if err != nil || !bytes.Equal(wire, checkpoint) {
		return VerifiedWorkspaceInline{}, ErrInvalidWorkspaceContext
	}
	return verified, nil
}

func verifyWorkspaceCheckpoint(scope WorkspaceCheckpointScope, expected ExpectedWorkspaceArtifact, reference, inline []byte) ([]byte, VerifiedWorkspaceInline, error) {
	if scope.Security.Validate() != nil || scope.Security.TenantID() != expected.TenantID || scope.RunIntentID != expected.RunIntentID {
		return nil, VerifiedWorkspaceInline{}, ErrInvalidWorkspaceContext
	}
	// All claims participate, including attempt and policy revision. Neither
	// these claims nor the supplied catalog are authenticated by this function.
	binding, err := json.Marshal(struct {
		Claims      securitycontext.Claims `json:"claims"`
		RunIntentID string                 `json:"run_intent_id"`
	}{scope.Security.Claims(), scope.RunIntentID})
	if err != nil {
		return nil, VerifiedWorkspaceInline{}, ErrInvalidWorkspaceContext
	}
	verified, err := VerifyWorkspaceInline(expected, reference, inline)
	if err != nil {
		return nil, VerifiedWorkspaceInline{}, ErrInvalidWorkspaceContext
	}
	wire, err := json.Marshal(workspaceCheckpointWire{
		Version:         1,
		ScopeDigest:     digest(append([]byte("runtime/workspace-checkpoint/scope/v1\x00"), binding...)),
		ReferenceDigest: verified.ReferenceDigest(),
		InlineDigest:    digest(inline),
	})
	if err != nil || len(wire) > maxWorkspaceCheckpointBytes {
		return nil, VerifiedWorkspaceInline{}, ErrInvalidWorkspaceContext
	}
	return wire, verified, nil
}
