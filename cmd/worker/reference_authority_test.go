package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReferenceAuthorityConfigFailClosed(t *testing.T) {
	if got, err := loadReferenceAuthority(true, ""); err != nil || got.Decision != nil || got.Guard != nil {
		t.Fatal("default enabled")
	}
	root := t.TempDir()
	path := filepath.Join(root, "authority.json")
	if err := os.WriteFile(path, []byte(`{"schema":"runtime.reference-authority.v1","decision":{"origin":"https://127.0.0.1:1234"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadReferenceAuthority(false, path); err == nil {
		t.Fatal("production enabled")
	}
	if _, err := loadReferenceAuthority(true, path); err == nil {
		t.Fatal("missing TLS credentials accepted")
	}
	if _, _, err := localTLS(endpointConfig{Origin: "https://example.com:443"}); err == nil {
		t.Fatal("external endpoint enabled")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readLocalAuthorityFile(path, true, 65536); err == nil {
		t.Fatal("public authority config accepted")
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(path, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := readLocalAuthorityFile(alias, false, 65536); err == nil {
		t.Fatal("symlink accepted")
	}
}
