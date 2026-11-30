package postgres_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFixedModelReceiptRequiresCompleteResponse(t *testing.T) {
	for _, tc := range []struct {
		name, finish string
		allowed      bool
	}{
		{"complete", `,"finish_reason":"stop"`, true},
		{"truncated", `,"finish_reason":"length"`, false},
		{"missing", "", false},
		{"null", `,"finish_reason":null`, false},
		{"tool", `,"finish_reason":"tool_calls"`, false},
		{"unknown", `,"finish_reason":"unknown"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `{"model":"local-smollm2","choices":[{"message":{"role":"assistant","content":"Hello!"}%s}],"usage":{"completion_tokens":3}}`, tc.finish)
			}))
			defer server.Close()
			digest, tokens, err := callFixedLocalModel(context.Background(), server.URL+"/v1/chat/completions")
			if !tc.allowed {
				if err == nil || digest != "" || tokens != 0 {
					t.Fatalf("incomplete response produced receipt: %q/%d (%v)", digest, tokens, err)
				}
				return
			}
			want := sha256.Sum256([]byte("Hello!"))
			if err != nil || tokens != 3 || digest != hex.EncodeToString(want[:]) {
				t.Fatalf("complete receipt mismatch: %q/%d (%v)", digest, tokens, err)
			}
		})
	}
}
