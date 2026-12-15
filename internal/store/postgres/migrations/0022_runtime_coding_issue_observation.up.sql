-- Disposable, fixed read-only Issue snapshot observation; not a permit.
-- One non-reclaimable reservation per recovered Coding checkpoint.
CREATE TABLE runtime_coding_issue_requests (
    run_id UUID PRIMARY KEY REFERENCES runtime_coding_model_receipts(run_id) ON DELETE RESTRICT,
    tool_execution_id UUID NOT NULL UNIQUE CHECK (tool_execution_id <> '00000000-0000-0000-0000-000000000000'),
    issue_digest TEXT NOT NULL CHECK (issue_digest ~ '^sha256:[0-9a-f]{64}$'),
    reserved_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (run_id, issue_digest)
);
CREATE TABLE runtime_coding_issue_receipts (
    run_id UUID PRIMARY KEY,
    issue_digest TEXT NOT NULL CHECK (issue_digest ~ '^sha256:[0-9a-f]{64}$'),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (run_id, issue_digest)
        REFERENCES runtime_coding_issue_requests(run_id, issue_digest) ON DELETE RESTRICT
);

CREATE TRIGGER runtime_coding_issue_request_no_mutation
BEFORE UPDATE OR DELETE ON runtime_coding_issue_requests
FOR EACH ROW EXECUTE FUNCTION reject_runtime_decision_checkpoint_mutation();
CREATE TRIGGER runtime_coding_issue_request_no_truncate
BEFORE TRUNCATE ON runtime_coding_issue_requests
FOR EACH STATEMENT EXECUTE FUNCTION reject_runtime_decision_checkpoint_mutation();
ALTER TABLE runtime_coding_issue_requests ENABLE ALWAYS TRIGGER runtime_coding_issue_request_no_mutation;
ALTER TABLE runtime_coding_issue_requests ENABLE ALWAYS TRIGGER runtime_coding_issue_request_no_truncate;

CREATE TRIGGER runtime_coding_issue_receipt_no_mutation
BEFORE UPDATE OR DELETE ON runtime_coding_issue_receipts
FOR EACH ROW EXECUTE FUNCTION reject_runtime_decision_checkpoint_mutation();
CREATE TRIGGER runtime_coding_issue_receipt_no_truncate
BEFORE TRUNCATE ON runtime_coding_issue_receipts
FOR EACH STATEMENT EXECUTE FUNCTION reject_runtime_decision_checkpoint_mutation();
ALTER TABLE runtime_coding_issue_receipts ENABLE ALWAYS TRIGGER runtime_coding_issue_receipt_no_mutation;
ALTER TABLE runtime_coding_issue_receipts ENABLE ALWAYS TRIGGER runtime_coding_issue_receipt_no_truncate;
