-- Old Runtime consumers only claim RUN_START_REQUESTED. Route finance at
-- the database write boundary so old writers remain safe during rollout.
-- An already attempted, unresolved start is UNKNOWN: do not relabel it or
-- convert a recovery lease into an initial finance submission.
LOCK TABLE runtime_outbox IN SHARE ROW EXCLUSIVE MODE;

DO $runtime_start_backfill$
BEGIN
    IF EXISTS (
        SELECT 1 FROM runtime_outbox o JOIN runs r
          ON r.run_id=o.aggregate_id AND r.tenant_id=o.tenant_id
        WHERE o.event_type='RUN_START_REQUESTED' AND o.delivered_at IS NULL
          AND r.run_intent_id IS NOT NULL
          AND r.input->>'schema'='data-agent.finance-query.v1'
          AND (o.attempts <> 0 OR o.lease_owner IS NOT NULL)
    ) THEN
        RAISE EXCEPTION 'unresolved finance start was already attempted; reconcile before migration';
    END IF;
END
$runtime_start_backfill$;

UPDATE runtime_outbox o
SET event_type='RUN_START_REQUESTED_FINANCE_V1'
FROM runs r
WHERE o.event_type='RUN_START_REQUESTED' AND o.delivered_at IS NULL
  AND o.attempts=0 AND o.lease_owner IS NULL
  AND r.run_id=o.aggregate_id AND r.tenant_id=o.tenant_id
  AND r.run_intent_id IS NOT NULL AND r.input->>'schema'='data-agent.finance-query.v1';

CREATE FUNCTION route_runtime_start_profile() RETURNS trigger
LANGUAGE plpgsql SET search_path TO pg_catalog
AS $runtime_start_profile$
DECLARE is_finance boolean;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF (OLD.event_type IN ('RUN_START_REQUESTED','RUN_START_REQUESTED_FINANCE_V1')
            OR NEW.event_type IN ('RUN_START_REQUESTED','RUN_START_REQUESTED_FINANCE_V1'))
           AND ROW(OLD.event_type,OLD.tenant_id,OLD.aggregate_id)
               IS DISTINCT FROM ROW(NEW.event_type,NEW.tenant_id,NEW.aggregate_id) THEN
            RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='Runtime start profile is immutable';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.event_type NOT IN ('RUN_START_REQUESTED','RUN_START_REQUESTED_FINANCE_V1') THEN
        RETURN NEW;
    END IF;
    EXECUTE format(
        'SELECT r.run_intent_id IS NOT NULL AND r.input->>''schema''=''data-agent.finance-query.v1''
           FROM %I.runs r WHERE r.run_id=$1 AND r.tenant_id=$2', TG_TABLE_SCHEMA)
      INTO is_finance USING NEW.aggregate_id, NEW.tenant_id;
    IF is_finance IS TRUE THEN
        NEW.event_type := 'RUN_START_REQUESTED_FINANCE_V1';
    ELSIF NEW.event_type = 'RUN_START_REQUESTED_FINANCE_V1' THEN
        RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='finance start event requires a finance ACP Run';
    END IF;
    RETURN NEW;
END
$runtime_start_profile$;

CREATE TRIGGER runtime_outbox_start_profile
BEFORE INSERT OR UPDATE ON runtime_outbox
FOR EACH ROW EXECUTE FUNCTION route_runtime_start_profile();
ALTER TABLE runtime_outbox ENABLE ALWAYS TRIGGER runtime_outbox_start_profile;

CREATE INDEX runtime_outbox_finance_start_claim_idx
    ON runtime_outbox (available_at, created_at, outbox_id)
    WHERE delivered_at IS NULL AND event_type = 'RUN_START_REQUESTED_FINANCE_V1';
