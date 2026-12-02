-- A cancellation request is not an execution command or a terminal result.
CREATE TABLE runtime_coding_cancel_requests (
    run_id UUID PRIMARY KEY REFERENCES runtime_coding_checkpoints(run_id) ON DELETE RESTRICT,
    request_id UUID NOT NULL CHECK (request_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TRIGGER runtime_coding_cancel_request_no_mutation
BEFORE UPDATE OR DELETE ON runtime_coding_cancel_requests
FOR EACH ROW EXECUTE FUNCTION reject_runtime_decision_checkpoint_mutation();

CREATE TRIGGER runtime_coding_cancel_request_no_truncate
BEFORE TRUNCATE ON runtime_coding_cancel_requests
FOR EACH STATEMENT EXECUTE FUNCTION reject_runtime_decision_checkpoint_mutation();

ALTER TABLE runtime_coding_cancel_requests ENABLE ALWAYS TRIGGER runtime_coding_cancel_request_no_mutation;
ALTER TABLE runtime_coding_cancel_requests ENABLE ALWAYS TRIGGER runtime_coding_cancel_request_no_truncate;
