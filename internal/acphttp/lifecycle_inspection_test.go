package acphttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/acphttp"
	"github.com/avaargsh/agent-runtime/internal/run"
)

type lifecycleStore struct {
	*fakeStore
	calls   int
	status  run.Status
	err     error
	receipt run.IntentReceipt
}

func (s *lifecycleStore) LookupIntentStatusWithPrincipal(_ context.Context, _ run.IntentStartRequest, _ run.PrincipalSnapshot) (run.IntentReceipt, run.Status, error) {
	s.calls++
	return s.receipt, s.status, s.err
}

func TestOptInLifecycleInspection(t *testing.T) {
	st := &lifecycleStore{fakeStore: &fakeStore{}, status: run.StatusQueued,
		receipt: run.IntentReceipt{TenantID: "t-1", RunIntentID: intentID,
			RequestDigest: "sha256:" + strings.Repeat("a", 64),
			RunID:         "11111111-1111-4111-8111-222222222222", WorkflowID: "agent-run/v1/11111111-1111-4111-8111-222222222222"}}
	principal := `"principal_context":{"version":"acp-principal/v1","project_id":"project-1","subject_id":"subject-1","actor_id":"actor-1","policy_revision":"rev-1","config_digest":"sha256:` + strings.Repeat("b", 64) + `"}`
	payload := strings.TrimSuffix(body(), "}") + "," + principal + "}"
	path := "/internal/v2/run-intents:inspect-lifecycle"
	h, err := acphttp.NewRunLifecycleInspectionHandler(st, acpID, "t-1")
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, target, raw string, authenticated, expired bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		if authenticated {
			authorized(req)
			leaf := req.TLS.PeerCertificates[0]
			leaf.NotBefore = time.Now().Add(-time.Hour)
			leaf.NotAfter = time.Now().Add(time.Hour)
			if expired {
				leaf.NotAfter = time.Now().Add(-time.Minute)
			}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	legacy, err := acphttp.NewHandler(st, acpID)
	if err != nil {
		t.Fatal(err)
	}
	if w := send(legacy, http.MethodPost, path, payload, true); w.Code != http.StatusNotFound {
		t.Fatalf("default route unexpectedly enabled: %d", w.Code)
	}
	if _, err := acphttp.NewRunLifecycleInspectionHandler(&fakeStore{}, acpID, "t-1"); err == nil {
		t.Fatal("missing status reader must fail closed")
	}
	for _, tc := range []struct {
		method, target, payload string
		auth, expired           bool
		want                    int
	}{
		{http.MethodPost, path, payload, false, false, http.StatusUnauthorized},
		{http.MethodPost, path, payload, true, true, http.StatusUnauthorized},
		{http.MethodGet, path, payload, true, false, http.StatusMethodNotAllowed},
		{http.MethodPost, "/internal/v2/run-intents:accept", payload, true, false, http.StatusNotFound},
		{http.MethodPost, path + "?x=1", payload, true, false, http.StatusBadRequest},
		{http.MethodPost, path, body(), true, false, http.StatusBadRequest},
		{http.MethodPost, path, strings.Replace(payload, `"tenant_id":"t-1"`, `"tenant_id":"t-2"`, 1), true, false, http.StatusForbidden},
	} {
		w := request(tc.method, tc.target, tc.payload, tc.auth, tc.expired)
		if w.Code != tc.want {
			t.Fatalf("denial: got %d want %d: %s", w.Code, tc.want, w.Body)
		}
	}
	if st.calls != 0 || len(st.receipts) != 0 {
		t.Fatal("denied request reached store or created a Run")
	}
	for _, status := range []run.Status{run.StatusQueued, run.StatusRunning, run.StatusCancelled} {
		st.status = status
		w := request(http.MethodPost, path, payload, true, false)
		var got map[string]any
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil ||
			got["status"] != "FOUND" || got["run_status"] != string(status) || got["run_id"] != st.receipt.RunID ||
			got["created"] != false || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("status response: %d %s", w.Code, w.Body)
		}
	}
	st.err = run.ErrIntentNotFound
	w := request(http.MethodPost, path, payload, true, false)
	var absent map[string]any
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &absent) != nil || len(absent) != 1 || absent["status"] != "ABSENT_UNCERTAIN" {
		t.Fatalf("absence response: %d %s", w.Code, w.Body)
	}
	st.err = nil
	st.status = "UNRECOGNIZED"
	w = request(http.MethodPost, path, payload, true, false)
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "run_status") {
		t.Fatalf("unknown status response: %d %s", w.Code, w.Body)
	}
	st.status = run.StatusQueued
	st.receipt.TenantID = "other"
	w = request(http.MethodPost, path, payload, true, false)
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "run_status") {
		t.Fatalf("mismatched receipt: %d %s", w.Code, w.Body)
	}
	if len(st.receipts) != 0 {
		t.Fatal("lifecycle handler created a Run")
	}
}
