package contextdata

import (
	"bytes"
	"strings"
	"testing"
)

func TestValidateWorkspaceCheckpointRecord(t *testing.T) {
	e, ref, inline := fixture([]byte("checkpoint data"))
	record, err := BuildWorkspaceCheckpoint(checkpointScope(t), e, ref, inline)
	if err != nil || ValidateWorkspaceCheckpointRecord(record) != nil {
		t.Fatalf("valid record: %v", err)
	}
	// Format validation is not authentication: structurally valid substituted
	// digests pass this boundary but fail recovery against trusted observations.
	other := bytes.Replace(record, []byte(digest(ref)), []byte("sha256:"+strings.Repeat("a", 64)), 1)
	if bytes.Equal(other, record) || ValidateWorkspaceCheckpointRecord(other) != nil {
		t.Fatal("format validation incorrectly implies authenticity")
	}
	if got, err := RecoverWorkspaceCheckpoint(checkpointScope(t), e, other, ref, inline); err != ErrInvalidWorkspaceContext || got.Content() != nil {
		t.Fatal("substituted digest recovered content")
	}
	for _, tc := range []struct {
		name string
		wire []byte
	}{
		{"empty", nil},
		{"oversize", bytes.Repeat([]byte("x"), 1025)},
		{"null", []byte("null")},
		{"missing", []byte(`{"version":1}`)},
		{"version", bytes.Replace(record, []byte(`"version":1`), []byte(`"version":2`), 1)},
		{"duplicate", append([]byte(`{"version":1,`), record[1:]...)},
		{"unknown", append([]byte(`{"content":"private",`), record[1:]...)},
		{"alias", bytes.Replace(record, []byte(`"version"`), []byte(`"Version"`), 1)},
		{"whitespace", append(bytes.Clone(record), '\n')},
		{"wrong_type", bytes.Replace(record, []byte(`"version":1`), []byte(`"version":"1"`), 1)},
		{"bad_digest", bytes.Replace(record, []byte(digest(ref)), []byte("sha256:"+strings.Repeat("z", 64)), 1)},
		{"uppercase_digest", bytes.Replace(record, []byte(digest(ref)), []byte("sha256:"+strings.Repeat("A", 64)), 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateWorkspaceCheckpointRecord(tc.wire); err != ErrInvalidWorkspaceContext {
				t.Fatalf("invalid record accepted: %v", err)
			}
		})
	}
}
