package postgres_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/activities"
	"github.com/avaargsh/agent-runtime/internal/decision"
	"github.com/avaargsh/agent-runtime/internal/executionsafety"
	"github.com/avaargsh/agent-runtime/internal/guard"
	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/avaargsh/agent-runtime/internal/workflows"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.temporal.io/sdk/client"
)

type literalGuardOffer struct {
	Origin, CA, CertFile, KeyFile string
}

// This is only the composed test fixture, never a production discovery or
// permission registry. The supplied Runtime credential is from the isolated
// controller, not a Guard database role or an ACP user's bearer token.
func submitLiveGuardProposal(t *testing.T, ctx context.Context, pool *pgxpool.Pool, cp run.DecisionCheckpoint,
	receipt run.DecisionContinuationReceipt, verifier *decision.ContinuationClient, dir, configPath string, configure func(*activities.GuardAdmission, literalGuardOffer), temporalClient client.Client) func() {
	t.Helper()
	if !filepath.IsAbs(configPath) {
		t.Fatal("absolute bound fixture required")
	}
	var offer struct {
		Origin       string
		CA           string
		LiteralFront bool
		Submission   struct {
			SchemaVersion string `json:"schema_version"`
			RunID         string `json:"run_id"`
			DecisionID    string `json:"decision_id"`
			PlanID        string `json:"plan_id"`
			PlanHash      string `json:"plan_hash"`
			StepID        string `json:"step_id"`
			Capability    struct{ ID, Version string }
			ResourceRef   string `json:"resource_ref"`
			Arguments     json.RawMessage
		}
	}
	raw := waitContinuationFixture(t, ctx, filepath.Join(dir, "guard-submission-offer"), 35*time.Second)
	if len(raw) > 16384 || json.Unmarshal(raw, &offer) != nil {
		t.Fatal("invalid isolated Guard listener offer")
	}
	s := offer.Submission
	if s.SchemaVersion != "action-submission.v1" || s.RunID != cp.RunID || s.DecisionID != cp.DecisionID || s.PlanHash != cp.PlanHash ||
		s.Capability.ID != "sre.metrics.read" || s.Capability.Version != "1.0.0" || s.ResourceRef != "payments" || string(s.Arguments) != "{}" {
		t.Fatal("offer differs from pinned local first metrics step")
	}
	// The fixture's trusted immutable release only allows the exact read
	// scope above. Bind that test policy to the existing ACP config/revision.
	// Guard still verifies the live independent ACP/Decision/Runtime bindings.
	pDigest := sha256.Sum256([]byte("local-fixture/metrics-admission-v1\x00" + cp.ConfigDigest + "\x00" + cp.PolicyRevision))
	binding := guard.Binding{AgentReleaseID: receipt.Authority.AgentReleaseID, ConfigDigest: cp.ConfigDigest, PolicyRevision: cp.PolicyRevision, ResourceRef: "payments",
		Policy: executionsafety.ToolPolicy{CapabilityID: "sre.metrics.read", CapabilityVersion: "1.0.0", PolicyDigest: "sha256:" + hex.EncodeToString(pDigest[:]),
			EffectClass: executionsafety.EffectReadOnly, Idempotent: true}}
	if os.Getenv("RUNTIME_LITERAL_COMPOSED_WORKER") != "" {
		// Match the actual installed worker's explicit metrics policy. The
		// independent Guard approval is still required and verified.
		binding.Policy.RequiresApproval = true
		binding.Policy.ApprovalPolicyRef = "local-metrics-review"
	}
	selection := guard.Selection{PlanID: s.PlanID, StepID: s.StepID, CapabilityID: s.Capability.ID, CapabilityVersion: s.Capability.Version, ResourceRef: s.ResourceRef}
	// Read only the separate test client credential, not the restricted
	// writer/reader DSNs in the controller's config JSON.
	credentialDir := filepath.Dir(configPath)
	cert, err := tls.LoadX509KeyPair(filepath.Join(credentialDir, "runtime-client.pem"), filepath.Join(credentialDir, "runtime-client.key"))
	if err != nil {
		t.Fatal("local Runtime fixture credential unavailable")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(offer.CA)) {
		t.Fatal("missing isolated Guard root")
	}
	client, err := guard.NewClient(offer.Origin, "spiffe://platform.example/ns/guard/sa/admission", roots, cert)
	if err != nil {
		t.Fatal(err)
	}
	store := postgres.New(pool)
	p, _, err := binding.Proposal(receipt, selection)
	if err != nil {
		t.Fatal(err)
	}
	var linked executionsafety.Proposal
	if offer.LiteralFront {
		// The literal Guard listener is contacted directly; do not invent
		// a lost ACK. The separate existing source lane proves that fault.
		var selected guard.Selection
		var e error
		linked, selected, e = guard.AdmitAcceptedMetrics(ctx, store, verifier, client, cp, binding)
		if e != nil || selected != selection || linked.State != executionsafety.ProposalSubmittedToGuard || linked.GuardOperationID == "" || linked.Version != 4 {
			t.Fatalf("literal Guard initial acceptance did not link exact proposal: %v", e)
		}
	} else {
		if _, selected, err := guard.AdmitAcceptedMetrics(ctx, store, verifier, client, cp, binding); !errors.Is(err, guard.ErrUnknown) || selected != selection {
			t.Fatalf("actual committed Guard response loss not unknown: %v", err)
		}
		unknown, err := store.GetProposal(ctx, cp.TenantID, p.ID)
		if err != nil || unknown.State != executionsafety.ProposalCommitAuthorized || unknown.GuardOperationID != "" || unknown.Version != 3 {
			t.Fatalf("lost HTTP ACK incorrectly advanced local ledger %v", err)
		}
		// Reconstruct service/store to model a fresh Runtime invocation. No
		// synthetic operation ID or direct receipt file is used for linking.
		linkedValue, selected, err := guard.AdmitAcceptedMetrics(ctx, postgres.New(pool), verifier, client, cp, binding)
		if err != nil || selected != selection || linkedValue.State != executionsafety.ProposalSubmittedToGuard || linkedValue.GuardOperationID == "" || linkedValue.Version != 4 {
			t.Fatalf("actual same-Run retry/link: %v", err)
		}
		linked = linkedValue
	}
	reused, selected, err := guard.AdmitAcceptedMetrics(ctx, postgres.New(pool), verifier, client, cp, binding)
	if err != nil || selected != selection || reused != linked {
		t.Fatalf("actual repeat changed linked proposal: %v", err)
	}
	var rows, links, events int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM runtime_proposals WHERE run_id=$1::uuid),
        (SELECT count(*) FROM runtime_execution_outbox WHERE run_id=$1::uuid AND event_type='GuardOperationLinked'),
        (SELECT count(*) FROM runtime_execution_outbox WHERE run_id=$1::uuid AND proposal_id=$2)`, cp.RunID, p.ID).Scan(&rows, &links, &events); err != nil || rows != 1 || links != 1 || events != 4 {
		t.Fatalf("actual Runtime proposal/link ledger mismatch %d %d %d %v", rows, links, events, err)
	}
	var auditRows, auditLinks int
	if err := pool.QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE guard_operation_id=$3 AND payload_digest=$4)
        FROM runtime_security_audit_events WHERE tenant_id=$1 AND proposal_id=$2`, cp.TenantID, p.ID, linked.GuardOperationID, p.ActionRequestDigest).Scan(&auditRows, &auditLinks); err != nil || auditRows != 4 || auditLinks != 1 {
		t.Fatalf("actual independent audit ledger mismatch %d %d %v", auditRows, auditLinks, err)
	}
	historical, err := store.GetProposal(ctx, cp.TenantID, p.ID)
	if err != nil || historical != linked {
		t.Fatal("independent Runtime readback did not match link")
	}
	if os.Getenv("GUARD_EXTERNAL_KNOWN_READ") == "1" {
		configure(&activities.GuardAdmission{Store: store, Decision: verifier, Client: client, Binding: binding, TenantID: cp.TenantID},
			literalGuardOffer{Origin: offer.Origin, CA: offer.CA, CertFile: filepath.Join(credentialDir, "runtime-client.pem"), KeyFile: filepath.Join(credentialDir, "runtime-client.key")})
		if err := temporalClient.SignalWorkflow(ctx, cp.WorkflowID, cp.ExecutionID, workflows.GuardAdmissionReadySignal, nil); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(30 * time.Second)
		var checkpoint run.GuardAdmissionCheckpoint
		for time.Now().Before(deadline) {
			q, e := temporalClient.QueryWorkflow(ctx, cp.WorkflowID, cp.ExecutionID, workflows.GuardAdmissionCheckpointQuery)
			if e == nil && q.Get(&checkpoint) == nil && checkpoint.Matches(cp) {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !checkpoint.Matches(cp) || checkpoint.OperationID != linked.GuardOperationID {
			t.Fatal("actual Workflow did not recover existing Guard link")
		}
	}
	// Only send the completed operation selector for Guard to independently
	// read its own different database, exact bytes, key and original identity.
	tmp := filepath.Join(dir, "runtime-guard-linked.tmp")
	if err := os.WriteFile(tmp, []byte(linked.GuardOperationID), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, "runtime-guard-linked")); err != nil {
		t.Fatal(err)
	}
	t.Logf("RUNTIME_GUARD_SUBMISSION_LINK_PASS run=%s attempt=%s turn=%s step=%s operation=%s proposals=1 links=1 events=4 audit=4 decision_selector=verified_record unknown_recovered=%t literal_front=%t", cp.RunID, cp.AttemptID, cp.TurnID, s.StepID, linked.GuardOperationID, !offer.LiteralFront, offer.LiteralFront)
	if os.Getenv("GUARD_EXTERNAL_KNOWN_READ") == "1" {
		marker := waitContinuationFixture(t, ctx, filepath.Join(dir, "guard-known-read-ready"), 150*time.Second)
		if string(marker) != linked.GuardOperationID {
			t.Fatal("wrong actual known read operation")
		}
		if err := temporalClient.SignalWorkflow(ctx, cp.WorkflowID, cp.ExecutionID, workflows.KnownReadReadySignal, map[string]string{"value": "forged"}); err != nil {
			t.Fatal(err)
		}
		var terminal run.DecisionCheckpoint
		if err := temporalClient.GetWorkflow(ctx, cp.WorkflowID, cp.ExecutionID).Get(ctx, &terminal); err != nil || terminal.Phase != run.KnownReadCommitted || terminal.RunID != cp.RunID {
			t.Fatalf("actual Workflow terminal %v %+v", err, terminal)
		}
		var state, value, digest string
		var results, events int
		if err := pool.QueryRow(ctx, `SELECT r.status,k.fact->>'value',k.evidence_digest,(SELECT count(*) FROM runtime_known_read_results),(SELECT count(*) FROM runtime_outbox WHERE event_type='RUN_KNOWN_READ_COMMITTED') FROM runs r JOIN runtime_known_read_results k ON k.run_id=r.run_id WHERE r.run_id=$1::uuid AND k.operation_id=$2::uuid`, cp.RunID, linked.GuardOperationID).Scan(&state, &value, &digest, &results, &events); err != nil || state != "SUCCEEDED" || len(digest) != 64 || results != 1 || events != 1 {
			t.Fatalf("actual known read %s %s %s %d %d %v", state, value, digest, results, events, err)
		}
		metric, err := strconv.ParseFloat(value, 64)
		if err != nil || metric <= 0.05 || metric > 1 {
			t.Fatal("actual metric outside isolated latency range")
		}
		if err := os.WriteFile(filepath.Join(dir, "runtime-known-read-committed"), []byte(linked.GuardOperationID), 0600); err != nil {
			t.Fatal(err)
		}
		t.Logf("RUNTIME_KNOWN_READ_WORKFLOW_PASS run=%s operation=%s evidence=%s result=1 audit=1 status=SUCCEEDED temporal=COMPLETED", cp.RunID, linked.GuardOperationID, digest)
	}
	return func() {
		if _, _, err := guard.AdmitAcceptedMetrics(ctx, postgres.New(pool), verifier, client, cp, binding); !errors.Is(err, run.ErrDecisionPreparationDenied) {
			t.Fatalf("revoked source allowed fresh Runtime submission: %v", err)
		}
		got, err := store.GetProposal(ctx, cp.TenantID, p.ID)
		if err != nil || got != linked {
			t.Fatal("revocation erased historical Runtime link")
		}
		t.Logf("RUNTIME_GUARD_SUBMISSION_REVOKED_PASS run=%s operation=%s historical_link_preserved=true", cp.RunID, linked.GuardOperationID)
	}
}
