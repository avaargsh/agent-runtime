package run

import (
	"crypto/sha256"
	"encoding/hex"
	"github.com/google/uuid"
	"math"
	"regexp"
	"strconv"
	"time"
)

const KnownReadResultSchema = "guard.known-read-result.v1"
const KnownReadCommitted = "KNOWN_READ_COMMITTED"

var knownReadDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// KnownReadFact is the authenticated Guard projection retained in Runtime.
// It is not an execution grant. The shorter-lived current-authority receipt
// is checked at commit and is not stored as a continuing authorization.
type KnownReadFact struct {
	SchemaVersion    string    `json:"schema_version"`
	TenantID         string    `json:"tenant_id"`
	RunID            string    `json:"run_id"`
	RuntimeAttemptID string    `json:"runtime_attempt_id"`
	TurnID           string    `json:"turn_id"`
	DecisionID       string    `json:"decision_id"`
	PlanHash         string    `json:"plan_hash"`
	StepID           string    `json:"step_id"`
	OperationID      string    `json:"operation_id"`
	PermitID         string    `json:"permit_id"`
	AttemptID        string    `json:"attempt_id"`
	ActionHash       string    `json:"action_hash"`
	EvidenceDigest   string    `json:"evidence_digest"`
	ReceiptID        string    `json:"receipt_id"`
	Value            string    `json:"value"`
	ObservedAt       time.Time `json:"observed_at"`
}
type KnownReadReceipt struct {
	KnownReadFact
	ValidUntil time.Time `json:"valid_until"`
}

func (f KnownReadFact) Matches(cp DecisionCheckpoint, link GuardAdmissionCheckpoint) bool {
	expected := sha256.Sum256([]byte("runtime/decision-step/v1\x00" + cp.RunID + "\x00" + cp.TurnID + "\x00" + link.StepID))
	if link.ProposalID != "decision-step-"+hex.EncodeToString(expected[:]) {
		return false
	}

	if cp.AcceptedDecisionRef.Validate() != nil || cp.Phase != DecisionAccepted || !link.Matches(cp) || f.SchemaVersion != KnownReadResultSchema || f.TenantID != cp.TenantID || f.RunID != cp.RunID || f.RuntimeAttemptID != cp.AttemptID || f.TurnID != cp.TurnID || f.DecisionID != cp.DecisionID || f.PlanHash != cp.PlanHash || f.StepID != link.StepID || f.OperationID != link.OperationID || !knownReadDigest.MatchString(f.ActionHash) || !knownReadDigest.MatchString(f.EvidenceDigest) || f.ReceiptID != "local-metrics-"+f.AttemptID || f.ObservedAt.IsZero() || !f.ObservedAt.Equal(f.ObservedAt.Truncate(time.Microsecond)) {
		return false
	}
	for _, v := range []string{f.OperationID, f.PermitID, f.AttemptID} {
		id, err := uuid.Parse(v)
		if err != nil || id == uuid.Nil || id.String() != v {
			return false
		}
	}
	value, err := strconv.ParseFloat(f.Value, 64)
	return err == nil && !math.IsInf(value, 0) && !math.IsNaN(value) && value >= 0 && strconv.FormatFloat(value, 'g', -1, 64) == f.Value
}
func (r KnownReadReceipt) Current(cp DecisionCheckpoint, link GuardAdmissionCheckpoint, now time.Time) bool {
	return r.KnownReadFact.Matches(cp, link) && !now.IsZero() && !r.ObservedAt.After(now) && r.ValidUntil.After(now) && !r.ValidUntil.After(now.Add(15*time.Second)) && r.ValidUntil.After(r.ObservedAt)
}

// KnownReadCheckpoint only carries references in Temporal history. The
// metric value and original result live in the authenticated Runtime DB.
type KnownReadCheckpoint struct{ RunID, AttemptID, TurnID, OperationID, EvidenceDigest, Phase string }

func (f KnownReadFact) Checkpoint() KnownReadCheckpoint {
	return KnownReadCheckpoint{f.RunID, f.RuntimeAttemptID, f.TurnID, f.OperationID, f.EvidenceDigest, KnownReadCommitted}
}

// KnownReadSummary is a historical result projection suitable for ACP's
// principal-bound lifecycle reader. The ACP caller must reauthorize
// disclosure; no raw receipt, token, or execution grant is returned.
type KnownReadSummary struct {
	OperationID    string    `json:"operation_id"`
	AttemptID      string    `json:"attempt_id"`
	EvidenceDigest string    `json:"evidence_digest"`
	Value          string    `json:"value"`
	ObservedAt     time.Time `json:"observed_at"`
}

func (s KnownReadSummary) Valid() bool {
	for _, v := range []string{s.OperationID, s.AttemptID} {
		id, err := uuid.Parse(v)
		if err != nil || id == uuid.Nil || id.String() != v {
			return false
		}
	}
	f, err := strconv.ParseFloat(s.Value, 64)
	return err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f >= 0 && strconv.FormatFloat(f, 'g', -1, 64) == s.Value && knownReadDigest.MatchString(s.EvidenceDigest) && !s.ObservedAt.IsZero()
}
