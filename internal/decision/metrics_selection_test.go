package decision

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/avaargsh/agent-runtime/internal/run"
)

func TestMetricsSelectionRequiresExactFreshRecordAndOneScopedReadOnlyStep(t *testing.T) {
	a := run.DecisionAuthority{SchemaVersion: run.DecisionAuthoritySchema, TenantID: "tenant", RunID: "11111111-2222-4333-8444-555555555555", RunIntentID: "11111111-2222-4333-8444-555555555556",
		RequestDigest: "sha256:" + strings.Repeat("a", 64), WorkflowID: run.ACPWorkflowPrefix + "11111111-2222-4333-8444-555555555555",
		ExecutionID: "11111111-2222-4333-8444-555555555557", AttemptID: "11111111-2222-4333-8444-555555555558",
		TurnID: "11111111-2222-4333-8444-555555555559", InvocationID: "11111111-2222-4333-8444-555555555559",
		AgentID: "agent", AgentReleaseID: "release", SessionID: "session", ProjectID: "project", SubjectID: "subject", ActorID: "subject",
		PolicyRevision: "policy", ConfigDigest: "sha256:" + strings.Repeat("a", 64), InputDigest: "sha256:" + strings.Repeat("b", 64), Phase: run.DecisionWaitingAuthority,
		Status: "RUNNING", BreakerState: "CLOSED", BreakerEpoch: 1, BreakerVersion: 1}
	id, _ := json.Marshal(struct{ TenantID, InvocationID string }{a.TenantID, a.InvocationID})
	sum := sha256.Sum256(id)
	r := run.DecisionContinuationReceipt{SchemaVersion: run.DecisionContinuationSchema, Authority: a, DecisionID: "dec_" + hex.EncodeToString(sum[:]), PlanHash: strings.Repeat("c", 64)}
	step := `{"step_id":"step-metrics","kind":"OBSERVE_METRICS","target_ref":"payments","read_only":true,"capability":{"id":"sre.metrics.read","version":"1.0.0","effect_class":"read_only","idempotency":"safe","tenant_scoped":true}}`
	record := func(steps string) string {
		return `{"decision_id":"` + r.DecisionID + `","tenant_id":"tenant","subject_id":"subject","agent_id":"agent","session_id":"session","run_id":"` + a.RunID + `","invocation_id":"` + a.InvocationID + `","status":"PROPOSED","plan":{"plan_id":"plan","plan_hash":"` + r.PlanHash + `","steps":[` + steps + `]}}`
	}
	inspection := func(rec string) []byte { return []byte(`{"status":"FOUND","record":` + rec + `}`) }
	digest := func(rec string) run.DecisionContinuationReceipt {
		rr := r
		h := sha256.Sum256([]byte(rec))
		rr.RecordSHA256 = hex.EncodeToString(h[:])
		return rr
	}
	valid := record(step)
	got, err := metricsSelectionFromInspection(inspection(valid), digest(valid))
	if err != nil || got != (MetricsSelection{"plan", "step-metrics", "sre.metrics.read", "1.0.0", "payments"}) {
		t.Fatalf("valid selector %v %+v", err, got)
	}
	for name, bad := range map[string]string{
		"duplicate_metrics": record(step + "," + step), "missing_metrics": record(""),
		"write":      record(strings.Replace(step, `"read_only":true`, `"read_only":false`, 1)),
		"foreign":    strings.Replace(valid, `"tenant_id":"tenant"`, `"tenant_id":"other"`, 1),
		"effect":     record(strings.Replace(step, `"effect_class":"read_only"`, `"effect_class":"write"`, 1)),
		"unscoped":   record(strings.Replace(step, `"tenant_scoped":true`, `"tenant_scoped":false`, 1)),
		"wrong_hash": strings.Replace(valid, r.PlanHash, strings.Repeat("f", 64), 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := metricsSelectionFromInspection(inspection(bad), digest(bad)); err == nil {
				t.Fatal("invalid selector accepted")
			}
		})
	}
	if _, err := metricsSelectionFromInspection(inspection(strings.Replace(valid, "payments", "other", 1)), digest(valid)); err == nil {
		t.Fatal("record digest drift accepted")
	}
	if _, err := metricsSelectionFromInspection([]byte(`{"status":"FOUND","status":"FOUND","record":`+valid+`}`), digest(valid)); err == nil {
		t.Fatal("ambiguous outer response accepted")
	}
}
