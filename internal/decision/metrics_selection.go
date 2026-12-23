package decision

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"

	"github.com/avaargsh/agent-runtime/internal/run"
)

// MetricsSelection contains only references from an authenticated immutable
// Decision record. It is never a permit, tool result or execution command.
type MetricsSelection struct {
	PlanID, StepID, CapabilityID, CapabilityVersion, ResourceRef string
}

// ReadMetricsSelection reads the historical record using the same pinned
// Runtime TLS identity. Its raw bytes must hash to the *fresh* continuation
// receipt; the historical endpoint alone does not establish authorization.
// Only the narrow selector leaves this method, never evidence bodies.
func (c *ContinuationClient) ReadMetricsSelection(ctx context.Context, receipt run.DecisionContinuationReceipt) (MetricsSelection, error) {
	var empty MetricsSelection
	if c == nil || c.http == nil || receipt.Validate() != nil {
		return empty, run.ErrDecisionPreparationDenied
	}
	a := receipt.Authority
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.origin+"/internal/v1/decision-turns/"+a.RunID+"/"+a.InvocationID, nil)
	if err != nil {
		return empty, ErrContinuationUnavailable
	}
	injectDecisionTraceContext(ctx, req.Header)
	res, err := c.http.Do(req)
	if err != nil {
		return empty, ErrContinuationUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusForbidden || res.StatusCode == http.StatusUnauthorized {
		return empty, run.ErrDecisionPreparationDenied
	}
	if res.StatusCode != http.StatusOK || res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Content-Type") != "application/json" {
		return empty, ErrContinuationUnavailable
	}
	const maxRecord = 256 * 1024
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxRecord+1))
	if err != nil || len(raw) > maxRecord || len(raw) == 0 {
		return empty, ErrContinuationUnavailable
	}
	return metricsSelectionFromInspection(raw, receipt)
}

func metricsSelectionFromInspection(raw []byte, r run.DecisionContinuationReceipt) (MetricsSelection, error) {
	var empty MetricsSelection
	var envelope struct {
		Status string          `json:"status"`
		Record json.RawMessage `json:"record"`
	}
	if json.Unmarshal(raw, &envelope) != nil || envelope.Status != "FOUND" || len(envelope.Record) == 0 || r.Validate() != nil {
		return empty, run.ErrDecisionPreparationDenied
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(canonical, bytes.TrimSpace(raw)) {
		return empty, run.ErrDecisionPreparationDenied
	}
	h := sha256.Sum256(envelope.Record)
	if hex.EncodeToString(h[:]) != r.RecordSHA256 {
		return empty, run.ErrDecisionPreparationDenied
	}
	// The Decision owner hashes the full canonical record. Only its
	// selector projection is parsed here, with no raw record in history.
	var record struct {
		DecisionID   string `json:"decision_id"`
		TenantID     string `json:"tenant_id"`
		SubjectID    string `json:"subject_id"`
		AgentID      string `json:"agent_id"`
		SessionID    string `json:"session_id"`
		RunID        string `json:"run_id"`
		InvocationID string `json:"invocation_id"`
		Status       string `json:"status"`
		Plan         struct {
			ID    string `json:"plan_id"`
			Hash  string `json:"plan_hash"`
			Steps []struct {
				ID         string `json:"step_id"`
				Kind       string `json:"kind"`
				Resource   string `json:"target_ref"`
				ReadOnly   bool   `json:"read_only"`
				Capability struct {
					ID           string `json:"id"`
					Version      string `json:"version"`
					Effect       string `json:"effect_class"`
					Idempotency  string `json:"idempotency"`
					TenantScoped bool   `json:"tenant_scoped"`
				} `json:"capability"`
			} `json:"steps"`
		} `json:"plan"`
	}
	a := r.Authority
	if json.Unmarshal(envelope.Record, &record) != nil || record.Status != "PROPOSED" || record.DecisionID != r.DecisionID ||
		record.TenantID != a.TenantID || record.SubjectID != a.SubjectID || record.AgentID != a.AgentID ||
		record.SessionID != a.SessionID || record.RunID != a.RunID || record.InvocationID != a.InvocationID ||
		record.Plan.ID == "" || record.Plan.Hash != r.PlanHash {
		return empty, run.ErrDecisionPreparationDenied
	}
	var selected MetricsSelection
	count := 0
	for _, s := range record.Plan.Steps {
		if s.Capability.ID != "sre.metrics.read" {
			continue
		}
		count++
		if s.ID == "" || s.Kind != "OBSERVE_METRICS" || s.Resource == "" || !s.ReadOnly ||
			s.Capability.Version != "1.0.0" || s.Capability.Effect != "read_only" || s.Capability.Idempotency != "safe" || !s.Capability.TenantScoped {
			return empty, run.ErrDecisionPreparationDenied
		}
		selected = MetricsSelection{record.Plan.ID, s.ID, s.Capability.ID, s.Capability.Version, s.Resource}
	}
	if count != 1 {
		return empty, run.ErrDecisionPreparationDenied
	}
	return selected, nil
}
