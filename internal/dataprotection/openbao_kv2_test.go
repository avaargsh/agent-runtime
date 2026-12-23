package dataprotection

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func baoTestConfig(s *httptest.Server, mount string) OpenBaoKV2Config {
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	return OpenBaoKV2Config{Origin: s.URL, Mount: mount, RootCAs: roots,
		Token: func(context.Context, Scope) (string, error) { return "fixture-token", nil }}
}

func TestOpenBaoKV2AdapterUsesCASAndExactKeyVersion(t *testing.T) {
	ctx := context.Background()
	scope := Scope{TenantID: "tenant-a", RunID: "run/../one"}
	tokenID := strings.Repeat("a", 32)
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	var calls atomic.Int32
	record := VaultRecord{DataType: DataTypeEmail, KeyID: "kv2-v1", Nonce: make([]byte, 12), Ciphertext: make([]byte, 17), ExpiresAt: time.Now().UTC().Truncate(time.Microsecond).Add(time.Hour)}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("X-Vault-Token") != "fixture-token" || r.Header.Get("X-Vault-Request") != "true" {
			t.Error("missing OpenBao workload token")
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == "POST" && r.URL.Path == "/v1/runtime-records/data/records/74656e616e742d61/72756e2f2e2e2f6f6e65/"+tokenID:
			var body struct {
				Options map[string]int             `json:"options"`
				Data    map[string]json.RawMessage `json:"data"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Options) != 1 || body.Options["cas"] != 0 || len(body.Data) != 5 {
				t.Error("invalid create-only ciphertext payload")
			}
			if string(body.Data["data_type"]) != `"EMAIL"` || string(body.Data["key_id"]) != `"kv2-v1"` {
				t.Error("wrong record metadata")
			}
			fmt.Fprint(w, `{"data":{"version":1,"destroyed":false,"deletion_time":""}}`)
		case r.Method == "GET" && r.URL.Path == "/v1/runtime-keys/data/keys/74656e616e742d61":
			if r.URL.Query().Get("version") != "1" {
				t.Error("historical version not requested")
			}
			fmt.Fprintf(w, `{"data":{"data":{"key":%q},"metadata":{"version":1,"destroyed":false,"deletion_time":""}}}`, key)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	recordConfig := baoTestConfig(server, "runtime-records")
	recordConfig.Token = func(_ context.Context, got Scope) (string, error) {
		if got != scope {
			t.Error("record credential requested for wrong scope")
		}
		return "fixture-token", nil
	}
	store, err := NewOpenBaoRecordStore(recordConfig)
	if err != nil {
		t.Fatal(err)
	}
	keyConfig := baoTestConfig(server, "runtime-keys")
	keyConfig.Token = func(_ context.Context, got Scope) (string, error) {
		if got != (Scope{TenantID: scope.TenantID}) {
			t.Error("key credential requested for wrong tenant scope")
		}
		return "fixture-token", nil
	}
	provider, err := NewOpenBaoKeyProvider(keyConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Create(ctx, scope, tokenID, record); err != nil {
		t.Fatal(err)
	}
	got, err := provider.KeyByID(ctx, scope.TenantID, "kv2-v1")
	if err != nil || got.ID != "kv2-v1" || len(got.Key) != 32 {
		t.Fatalf("wrong key identity: %v", err)
	}
	if _, err := provider.KeyByID(ctx, scope.TenantID, "kv2-v01"); err == nil {
		t.Fatal("accepted ambiguous key version")
	}
	if err := store.Create(ctx, Scope{TenantID: "", RunID: scope.RunID}, tokenID, record); err == nil {
		t.Fatal("invalid scope accepted")
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("unexpected network calls: %d", got)
	}
}

func TestOpenBaoKV2AdapterFailsClosedOnRedirectUntrustedAndMalformedReplies(t *testing.T) {
	ctx := context.Background()
	var hits atomic.Int32
	sink := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer sink.Close()
	for _, tc := range []struct {
		name, body string
		status     int
	}{
		{"redirect", "", 302},
		{"permission", `{"errors":["private-backend-detail"]}`, 403},
		{"wrong version", `{"data":{"data":{"key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},"metadata":{"version":2,"destroyed":false,"deletion_time":""}}}`, 200},
		{"duplicate data", `{"data":{"data":{"key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},"metadata":{"version":1,"destroyed":false,"deletion_time":""}}}`, 200},
		{"missing metadata", `{"data":{"data":{"key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},"metadata":{"version":1}}}`, 200},
		{"deleted key", `{"data":{"data":{"key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},"metadata":{"version":1,"destroyed":false,"deletion_time":"2026-01-01T00:00:00Z"}}}`, 200},
		{"oversized body", strings.Repeat("x", 130<<10), 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if tc.status == 302 {
					w.Header().Set("Location", sink.URL)
				}
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer s.Close()
			p, err := NewOpenBaoKeyProvider(baoTestConfig(s, "runtime-keys"))
			if err != nil {
				t.Fatal(err)
			}
			got, err := p.KeyByID(ctx, "tenant-a", "kv2-v1")
			if err == nil || len(got.Key) != 0 || strings.Contains(err.Error(), "private-backend-detail") {
				t.Fatalf("failed to close boundary: key length %d, error %v", len(got.Key), err)
			}
		})
	}
	if hits.Load() != 0 {
		t.Fatal("redirect forwarded credential")
	}
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("request reached untrusted server") }))
	defer s.Close()
	cfg := baoTestConfig(s, "runtime-keys")
	cfg.RootCAs = x509.NewCertPool()
	p, err := NewOpenBaoKeyProvider(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.CurrentKey(ctx, "tenant-a"); err == nil {
		t.Fatal("untrusted TLS accepted")
	}
	cfg.Origin = "http://127.0.0.1:8200"
	if _, err := NewOpenBaoKeyProvider(cfg); err == nil {
		t.Fatal("plaintext origin accepted")
	}
	cfg.Origin = s.URL
	cfg.Mount = "../secrets"
	if _, err := NewOpenBaoRecordStore(cfg); err == nil {
		t.Fatal("invalid mount accepted")
	}
	cfg.Mount = "runtime-keys"
	cfg.Token = func(context.Context, Scope) (string, error) { return "", errors.New("sensitive token fault detail") }
	p, err = NewOpenBaoKeyProvider(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.CurrentKey(ctx, "tenant-a"); err == nil || strings.Contains(err.Error(), "sensitive token fault detail") {
		t.Fatal("credential failure not sanitized")
	}
}
