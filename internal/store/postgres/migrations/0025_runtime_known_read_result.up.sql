-- The existing accepted Decision and Guard admission are not a success.
-- Only an immutable, authenticated known read fact co-commits with its
-- actual local reference Run terminal state. No legacy success backfill.
CREATE TABLE runtime_known_read_results (
    run_id UUID PRIMARY KEY REFERENCES runtime_decision_acceptances(run_id) ON DELETE RESTRICT,
    tenant_id TEXT NOT NULL,
    runtime_attempt_id UUID NOT NULL,
    turn_id UUID NOT NULL REFERENCES runtime_decision_turns(turn_id) ON DELETE RESTRICT,
    proposal_id TEXT NOT NULL,
    operation_id UUID NOT NULL,
    guard_attempt_id UUID NOT NULL,
    evidence_digest TEXT NOT NULL CHECK (evidence_digest ~ '^[0-9a-f]{64}$'),
    fact JSONB NOT NULL CHECK (jsonb_typeof(fact)='object'),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE(tenant_id,operation_id),
    FOREIGN KEY(tenant_id,run_id,runtime_attempt_id) REFERENCES runtime_run_attempts(tenant_id,run_id,run_attempt_id) ON DELETE RESTRICT,
    FOREIGN KEY(tenant_id,proposal_id) REFERENCES runtime_proposals(tenant_id,proposal_id) ON DELETE RESTRICT,
    CHECK(fact->>'schema_version' IS NOT DISTINCT FROM 'guard.known-read-result.v1'),
    CHECK(fact->>'tenant_id' IS NOT DISTINCT FROM tenant_id),
    CHECK(fact->>'run_id' IS NOT DISTINCT FROM run_id::text),
    CHECK(fact->>'runtime_attempt_id' IS NOT DISTINCT FROM runtime_attempt_id::text),
    CHECK(fact->>'turn_id' IS NOT DISTINCT FROM turn_id::text),
    CHECK(fact->>'operation_id' IS NOT DISTINCT FROM operation_id::text),
    CHECK(fact->>'attempt_id' IS NOT DISTINCT FROM guard_attempt_id::text),
    CHECK(fact->>'evidence_digest' IS NOT DISTINCT FROM evidence_digest)
);
CREATE FUNCTION runtime_known_read_causal_v25() RETURNS trigger
LANGUAGE plpgsql AS $result$
BEGIN
    IF NOT EXISTS (
      SELECT 1 FROM runs r
      JOIN runtime_decision_acceptances d ON d.run_id=r.run_id AND d.tenant_id=r.tenant_id
      JOIN runtime_decision_turns t ON t.run_id=r.run_id AND t.tenant_id=r.tenant_id AND t.turn_id=d.turn_id
      JOIN runtime_proposals p ON p.run_id=r.run_id AND p.tenant_id=r.tenant_id AND p.turn_id=t.turn_id::text
      WHERE r.tenant_id=NEW.tenant_id AND r.run_id=NEW.run_id AND r.status='SUCCEEDED'
      AND p.proposal_id=NEW.proposal_id AND p.guard_operation_id=NEW.operation_id::text AND p.state='SUBMITTED_TO_GUARD'
      AND t.run_attempt_id=NEW.runtime_attempt_id AND t.turn_id=NEW.turn_id
      AND d.decision_id=NEW.fact->>'decision_id' AND d.plan_hash=NEW.fact->>'plan_hash'
    ) THEN RAISE EXCEPTION 'known read and exact successful Run must commit together' USING ERRCODE='23514';
    END IF;
    RETURN NULL;
END
$result$;
CREATE CONSTRAINT TRIGGER runtime_known_read_causal_v25 AFTER INSERT ON runtime_known_read_results
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION runtime_known_read_causal_v25();
CREATE TRIGGER runtime_known_read_no_mutation BEFORE UPDATE OR DELETE ON runtime_known_read_results
FOR EACH ROW EXECUTE FUNCTION reject_runtime_decision_checkpoint_mutation();
CREATE TRIGGER runtime_known_read_no_truncate BEFORE TRUNCATE ON runtime_known_read_results
FOR EACH STATEMENT EXECUTE FUNCTION reject_runtime_decision_checkpoint_mutation();
ALTER TABLE runtime_known_read_results ENABLE ALWAYS TRIGGER runtime_known_read_causal_v25;
ALTER TABLE runtime_known_read_results ENABLE ALWAYS TRIGGER runtime_known_read_no_mutation;
ALTER TABLE runtime_known_read_results ENABLE ALWAYS TRIGGER runtime_known_read_no_truncate;

CREATE FUNCTION runtime_known_read_run_fence_v25() RETURNS trigger
LANGUAGE plpgsql AS $result$
BEGIN
    IF OLD.status='SUCCEEDED' AND EXISTS(SELECT 1 FROM runtime_known_read_results k WHERE k.tenant_id=OLD.tenant_id AND k.run_id=OLD.run_id) THEN
        RAISE EXCEPTION 'known read terminal state is immutable' USING ERRCODE='23514';
    END IF;
    IF NEW.status='SUCCEEDED' AND EXISTS(SELECT 1 FROM runtime_proposals p
      WHERE p.tenant_id=NEW.tenant_id AND p.run_id=NEW.run_id AND p.state='SUBMITTED_TO_GUARD'
        AND p.tool_policy->>'CapabilityID'='sre.metrics.read')
      AND NOT EXISTS(SELECT 1 FROM runtime_known_read_results k WHERE k.tenant_id=NEW.tenant_id AND k.run_id=NEW.run_id)
    THEN RAISE EXCEPTION 'known read requires its immutable result' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END
$result$;
CREATE TRIGGER runtime_known_read_run_fence_v25 BEFORE UPDATE OF status ON runs
FOR EACH ROW WHEN (OLD.status IS DISTINCT FROM NEW.status AND (OLD.status='SUCCEEDED' OR NEW.status='SUCCEEDED'))
EXECUTE FUNCTION runtime_known_read_run_fence_v25();
ALTER TABLE runs ENABLE ALWAYS TRIGGER runtime_known_read_run_fence_v25;
