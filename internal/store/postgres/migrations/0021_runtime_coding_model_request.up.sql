-- One non-reclaimable pre-call observation marker for the disposable fixture.
-- A marker is not dispatch authorization, a provider ACK or a Run outcome.
CREATE TABLE runtime_coding_model_requests (
    run_id UUID PRIMARY KEY REFERENCES runtime_coding_checkpoints(run_id) ON DELETE RESTRICT,
    request_profile TEXT NOT NULL CHECK (request_profile = 'fixed-greeting/v1'),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TRIGGER runtime_coding_model_request_no_mutation
BEFORE UPDATE OR DELETE ON runtime_coding_model_requests
FOR EACH ROW EXECUTE FUNCTION reject_runtime_decision_checkpoint_mutation();

CREATE TRIGGER runtime_coding_model_request_no_truncate
BEFORE TRUNCATE ON runtime_coding_model_requests
FOR EACH STATEMENT EXECUTE FUNCTION reject_runtime_decision_checkpoint_mutation();

ALTER TABLE runtime_coding_model_requests ENABLE ALWAYS TRIGGER runtime_coding_model_request_no_mutation;
ALTER TABLE runtime_coding_model_requests ENABLE ALWAYS TRIGGER runtime_coding_model_request_no_truncate;
