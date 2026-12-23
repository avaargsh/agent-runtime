package postgres_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/acphttp"
	"github.com/avaargsh/agent-runtime/internal/executionsafety"
	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/google/uuid"
)

func TestRuntimeKnownReadResultAtomic(t *testing.T) {
	ctx := context.Background()
	pool, store, cp, accepted, binding, selection := guardProposalFixture(t)
	if _, err := store.AcceptDecisionContinuation(ctx, accepted.Authority, accepted); err != nil {
		t.Fatal(err)
	}
	cp.Phase, cp.DecisionID, cp.PlanHash, cp.RecordSHA256 = run.DecisionAccepted, accepted.DecisionID, accepted.PlanHash, accepted.RecordSHA256
	p, err := store.CommitAcceptedGuardProposal(ctx, accepted, binding, selection)
	if err != nil {
		t.Fatal(err)
	}
	op := uuid.NewString()
	p, err = store.LinkGuardOperation(ctx, executionsafety.GuardOperationLink{TenantID: p.TenantID, ProposalID: p.ID, GuardSubmissionKey: p.GuardSubmissionKey, ActionRequestDigest: p.ActionRequestDigest, OperationID: op})
	if err != nil {
		t.Fatal(err)
	}
	link := run.GuardAdmissionCheckpoint{RunID: cp.RunID, AttemptID: cp.AttemptID, TurnID: cp.TurnID, DecisionID: cp.DecisionID, PlanHash: cp.PlanHash, StepID: selection.StepID, ProposalID: p.ID, OperationID: op, Phase: run.GuardAdmissionLinked}
	attempt := uuid.NewString()
	now := time.Now().UTC().Truncate(time.Microsecond)
	receipt := run.KnownReadReceipt{KnownReadFact: run.KnownReadFact{SchemaVersion: run.KnownReadResultSchema, TenantID: cp.TenantID, RunID: cp.RunID, RuntimeAttemptID: cp.AttemptID, TurnID: cp.TurnID, DecisionID: cp.DecisionID, PlanHash: cp.PlanHash, StepID: link.StepID, OperationID: op, PermitID: uuid.NewString(), AttemptID: attempt, ActionHash: strings.Repeat("a", 64), EvidenceDigest: strings.Repeat("b", 64), ReceiptID: "local-metrics-" + attempt, Value: "0.075", ObservedAt: now}, ValidUntil: now.Add(10 * time.Second)}
	for _, mutation := range []func(*run.KnownReadReceipt){func(r *run.KnownReadReceipt) { r.OperationID = uuid.NewString() }, func(r *run.KnownReadReceipt) { r.TurnID = uuid.NewString() }, func(r *run.KnownReadReceipt) { r.ValidUntil = now }, func(r *run.KnownReadReceipt) { r.Value = "NaN" }} {
		bad := receipt
		mutation(&bad)
		if _, err = store.CommitKnownReadResult(ctx, cp, link, bad); err == nil {
			t.Fatal("bad result committed")
		}
	}
	if _, err = pool.Exec(ctx, "UPDATE runs SET status='SUCCEEDED' WHERE run_id=$1::uuid", cp.RunID); err == nil {
		t.Fatal("state-only success accepted")
	}
	if _, err = pool.Exec(ctx, `CREATE FUNCTION fail_known_read_audit() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'injected audit loss'; END$$; CREATE TRIGGER fail_known_read_audit BEFORE INSERT ON runtime_outbox FOR EACH ROW WHEN (NEW.event_type='RUN_KNOWN_READ_COMMITTED') EXECUTE FUNCTION fail_known_read_audit()`); err != nil {
		t.Fatal(err)
	}
	if _, err = store.CommitKnownReadResult(ctx, cp, link, receipt); err == nil {
		t.Fatal("audit failure committed")
	}
	var n int
	var status string
	if err = pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM runtime_known_read_results),status FROM runs WHERE run_id=$1::uuid", cp.RunID).Scan(&n, &status); err != nil || n != 0 || status != "RUNNING" {
		t.Fatalf("rollback count=%d status=%s %v", n, status, err)
	}
	if _, err = pool.Exec(ctx, "DROP TRIGGER fail_known_read_audit ON runtime_outbox; DROP FUNCTION fail_known_read_audit()"); err != nil {
		t.Fatal(err)
	}
	receipt.ValidUntil = time.Now().UTC().Add(10 * time.Second)
	result, err := store.CommitKnownReadResult(ctx, cp, link, receipt)
	if err != nil {
		t.Fatal(err)
	}
	restarted := postgres.New(pool)
	recovered, done, err := restarted.ReadCommittedKnownRead(ctx, cp, link)
	if err != nil || !done || recovered != result {
		t.Fatalf("lost commit ACK recovery %v %v %v", recovered, done, err)
	}
	receipt.ValidUntil = now // historical exact commit replay is not fresh permission.
	if replay, err := restarted.CommitKnownReadResult(ctx, cp, link, receipt); err != nil || replay != result {
		t.Fatalf("exact replay %v %v", replay, err)
	}
	receipt.Value = "0.076"
	if _, err = store.CommitKnownReadResult(ctx, cp, link, receipt); err == nil {
		t.Fatal("changed result overwritten")
	}
	if _, err = pool.Exec(ctx, "UPDATE runs SET status='RUNNING' WHERE run_id=$1::uuid", cp.RunID); err == nil {
		t.Fatal("terminal state regressed")
	}
	var audit int
	var value string
	if err = pool.QueryRow(ctx, `SELECT r.status,k.fact->>'value',(SELECT count(*) FROM runtime_outbox WHERE event_type='RUN_KNOWN_READ_COMMITTED') FROM runs r JOIN runtime_known_read_results k ON k.run_id=r.run_id WHERE r.run_id=$1::uuid`, cp.RunID).Scan(&status, &value, &audit); err != nil || status != "SUCCEEDED" || value != "0.075" || audit != 1 {
		t.Fatalf("durable fact %s %s %d %v", status, value, audit, err)
	}
	command := testIntent()
	command.Input = []byte(`{"objective":"sre_incident_triage","service":"payments","signal":"latency"}`)
	principal := trustedSnapshot()
	principal.ActorID = principal.SubjectID
	summary, err := store.LookupIntentKnownReadWithPrincipal(ctx, command, principal)
	if err != nil || summary == nil || summary.Value != "0.075" || summary.EvidenceDigest != result.EvidenceDigest {
		t.Fatalf("principal-bound result read: %+v %v", summary, err)
	}
	handler, err := acphttp.NewRunLifecycleInspectionHandler(store, principal.IssuerSPIFFEID, command.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	server, cert, makeClient := newRuntimeMTLSFixture(t, handler)
	call := func(c *http.Client, p run.PrincipalSnapshot) (int, map[string]any) {
		raw, _ := json.Marshal(map[string]any{"tenant_id": command.TenantID, "run_intent_id": command.RunIntentID, "request_digest": command.RequestDigest, "agent_id": command.AgentID, "agent_release_id": command.AgentReleaseID, "session_id": command.SessionID, "input": json.RawMessage(command.Input), "principal_context": map[string]string{"version": p.Version, "project_id": p.ProjectID, "subject_id": p.SubjectID, "actor_id": p.ActorID, "policy_revision": p.PolicyRevision, "config_digest": p.ConfigDigest}})
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/internal/v2/run-intents:inspect-lifecycle", bytes.NewReader(raw))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Content-Type", "application/json")
		res, e := c.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		var body map[string]any
		if e = json.NewDecoder(res.Body).Decode(&body); e != nil || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("runtime lifecycle response: %v", e)
		}
		return res.StatusCode, body
	}
	client := makeClient(cert(principal.IssuerSPIFFEID))
	code, body := call(client, principal)
	safe, ok := body["known_read_result"].(map[string]any)
	if code != http.StatusOK || body["run_status"] != "SUCCEEDED" || !ok || safe["value"] != "0.075" || safe["evidence_digest"] != summary.EvidenceDigest || len(safe) != 5 {
		t.Fatalf("mTLS lifecycle result: %d %+v", code, body)
	}
	other := principal
	other.SubjectID = "foreign-subject"
	if code, body = call(client, other); code != http.StatusConflict || body["known_read_result"] != nil {
		t.Fatal("foreign principal disclosed result")
	}
	if code, body = call(makeClient(cert("spiffe://example.org/other")), principal); code != http.StatusUnauthorized || body["known_read_result"] != nil {
		t.Fatal("foreign certificate disclosed result")
	}
	principal.SubjectID = "foreign-subject"
	if got, err := store.LookupIntentKnownReadWithPrincipal(ctx, command, principal); err == nil || got != nil {
		t.Fatal("wrong principal observed known read")
	}
	if _, err = pool.Exec(ctx, "ALTER TABLE runtime_known_read_results DISABLE TRIGGER runtime_known_read_no_mutation"); err != nil {
		t.Fatal(err)
	}
	if err = store.Migrate(ctx); err == nil {
		t.Fatal("migration startup accepted disabled result immutability")
	}
	t.Log("RUNTIME_KNOWN_READ_ATOMIC_PASS result=1 audit=1 status=SUCCEEDED ack_replay=true rollback=true")
}
