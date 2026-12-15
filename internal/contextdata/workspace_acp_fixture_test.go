package contextdata

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

// Fixtures are generated from ACP #249's pinned domain source, not the
// Runtime encoder. This is an offline contract check, not live authorization.
func TestACPWorkspaceProducerFixtures(t *testing.T) {
	data, err := os.ReadFile("testdata/acp_workspace.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures []struct {
		Name                   string
		Expected               ExpectedWorkspaceArtifact
		Raw, Reference, Inline []byte
	}
	if err := json.Unmarshal(data, &fixtures); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"escaped_utf8": true, "nil_empty": true, "allocated_empty": true, "binary": true}
	for _, f := range fixtures {
		if !want[f.Name] {
			t.Fatalf("unexpected or duplicate fixture %q", f.Name)
		}
		delete(want, f.Name)
		t.Run(f.Name, func(t *testing.T) {
			got, err := VerifyWorkspaceInline(f.Expected, f.Reference, f.Inline)
			if err != nil || !bytes.Equal(got.Content(), f.Raw) || (got.Content() == nil) != (f.Raw == nil) || got.ReferenceDigest() != digest(f.Reference) {
				t.Fatalf("ACP producer bytes rejected or altered: %v", err)
			}
			stale := f.Expected
			stale.ManifestRevision++
			if denied, err := VerifyWorkspaceInline(stale, f.Reference, f.Inline); err != ErrInvalidWorkspaceContext || denied.Content() != nil || denied.ReferenceDigest() != "" {
				t.Fatal("stale producer reference accepted")
			}
		})
	}
	if len(want) != 0 {
		t.Fatalf("missing fixtures: %v", want)
	}
}
