// Package contextdata validates data-only ACP Workspace projections. It does
// not fetch objects, authorize reads, or make execution decisions.
package contextdata

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path"
	"strings"
	"unicode/utf8"
)

var ErrInvalidWorkspaceContext = errors.New("invalid workspace context")

const (
	maxInlineBytes     = 1 << 20
	maxRefWireBytes    = 8192
	maxInlineWireBytes = ((maxInlineBytes+2)/3)*4 + maxRefWireBytes
)

// ExpectedWorkspaceArtifact must be derived independently from an authenticated,
// currently authorized ACP catalog observation for this RunIntent and path.
// Never populate it from the reference or inline payload being validated.
// A checkpoint alone cannot establish current authorization or freshness.
type ExpectedWorkspaceArtifact struct {
	TenantID, WorkspaceID, RunIntentID string
	ManifestRevision                   int64
	ManifestDigest, Path, AssetDigest  string
	SizeBytes                          int64
}

// VerifiedWorkspaceInline contains only untrusted content and the SHA-256 of
// its canonical reference. It is neither an instruction nor a read permit.
type VerifiedWorkspaceInline struct {
	content         []byte
	referenceDigest string
}

func (v VerifiedWorkspaceInline) Content() []byte         { return bytes.Clone(v.content) }
func (v VerifiedWorkspaceInline) ReferenceDigest() string { return v.referenceDigest }

// These private projections match ACP #249 (cb20d4d931a8e1368c6bf9822825b29d1237b499).
// Field order is part of the existing internal canonical Go JSON encoding.
// They do not define a new public protocol.
type assetWire struct {
	Path      string `json:"path"`
	Digest    string `json:"digest"`
	SizeBytes int64  `json:"size_bytes"`
}

type referenceWire struct {
	Source               string    `json:"source"`
	TrustLevel           string    `json:"trust_level"`
	InstructionAuthority string    `json:"instruction_authority"`
	TenantID             string    `json:"tenant_id"`
	WorkspaceID          string    `json:"workspace_id"`
	RunIntentID          string    `json:"run_intent_id"`
	ManifestRevision     int64     `json:"manifest_revision"`
	ManifestDigest       string    `json:"manifest_digest"`
	Asset                assetWire `json:"asset"`
}

type inlineWire struct {
	Source               string    `json:"source"`
	TrustLevel           string    `json:"trust_level"`
	InstructionAuthority string    `json:"instruction_authority"`
	TenantID             string    `json:"tenant_id"`
	WorkspaceID          string    `json:"workspace_id"`
	ManifestRevision     int64     `json:"manifest_revision"`
	ManifestDigest       string    `json:"manifest_digest"`
	Asset                assetWire `json:"asset"`
	Content              []byte    `json:"content"`
}

// VerifyWorkspaceInline checks both received wires against the same independently
// authorized expectation. The inline wire has no RunIntentID; its scope is
// checked against the separately validated reference and expected RunIntent.
// This checks consistency only, not live revocation or the origin of the bytes.
func VerifyWorkspaceInline(expected ExpectedWorkspaceArtifact, reference, inline []byte) (VerifiedWorkspaceInline, error) {
	var zero VerifiedWorkspaceInline
	if len(reference) == 0 || len(reference) > maxRefWireBytes || len(inline) == 0 || len(inline) > maxInlineWireBytes || !expected.valid() {
		return zero, ErrInvalidWorkspaceContext
	}
	asset := assetWire{Path: expected.Path, Digest: expected.AssetDigest, SizeBytes: expected.SizeBytes}
	ref := referenceWire{
		Source: "workspace.artifact", TrustLevel: "untrusted", InstructionAuthority: "none",
		TenantID: expected.TenantID, WorkspaceID: expected.WorkspaceID, RunIntentID: expected.RunIntentID,
		ManifestRevision: expected.ManifestRevision, ManifestDigest: expected.ManifestDigest, Asset: asset,
	}
	canonicalRef, err := json.Marshal(ref)
	if err != nil || !bytes.Equal(reference, canonicalRef) {
		return zero, ErrInvalidWorkspaceContext
	}
	var received inlineWire
	if err := json.Unmarshal(inline, &received); err != nil || int64(len(received.Content)) != expected.SizeBytes || digest(received.Content) != expected.AssetDigest {
		return zero, ErrInvalidWorkspaceContext
	}
	projected := inlineWire{
		Source: "workspace.file", TrustLevel: "untrusted", InstructionAuthority: "none",
		TenantID: expected.TenantID, WorkspaceID: expected.WorkspaceID,
		ManifestRevision: expected.ManifestRevision, ManifestDigest: expected.ManifestDigest, Asset: asset,
		Content: received.Content,
	}
	canonicalInline, err := json.Marshal(projected)
	if err != nil || !bytes.Equal(inline, canonicalInline) {
		return zero, ErrInvalidWorkspaceContext
	}
	return VerifiedWorkspaceInline{content: received.Content, referenceDigest: digest(canonicalRef)}, nil
}

func (e ExpectedWorkspaceArtifact) valid() bool {
	return validID(e.TenantID) && validID(e.WorkspaceID) && validID(e.RunIntentID) &&
		e.ManifestRevision > 0 && validDigest(e.ManifestDigest) && validDigest(e.AssetDigest) &&
		e.SizeBytes >= 0 && e.SizeBytes <= maxInlineBytes && validPath(e.Path)
}

func validID(s string) bool {
	if len(s) == 0 || len(s) > 128 || s[0] == '.' || s[0] == '-' || strings.Contains(s, "..") {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

func validPath(p string) bool {
	if len(p) == 0 || len(p) > 512 || !utf8.ValidString(p) || strings.HasPrefix(p, "/") || strings.HasPrefix(p, ".") || strings.ContainsAny(p, "\\:\x00\r\n\t") {
		return false
	}
	for _, segment := range strings.Split(p, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	return path.Clean(p) == p
}

func validDigest(s string) bool {
	if len(s) != 71 || !strings.HasPrefix(s, "sha256:") || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s[7:])
	return err == nil
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}
