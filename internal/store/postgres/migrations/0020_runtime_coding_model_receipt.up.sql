-- Immutable receipt of a bounded, disposable fixed-model observation.
-- It neither authorizes dispatch nor establishes business completion.
CREATE TABLE runtime_coding_model_receipts (
    run_id UUID PRIMARY KEY REFERENCES runtime_coding_checkpoints(run_id) ON DELETE RESTRICT,
    output_sha256 TEXT NOT NULL CHECK (output_sha256 ~ '^[0-9a-f]{64}$'),
    output_tokens INTEGER NOT NULL CHECK (output_tokens BETWEEN 1 AND 24),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TRIGGER runtime_coding_model_receipt_no_mutation
BEFORE UPDATE OR DELETE ON runtime_coding_model_receipts
FOR EACH ROW EXECUTE FUNCTION reject_runtime_decision_checkpoint_mutation();

CREATE TRIGGER runtime_coding_model_receipt_no_truncate
BEFORE TRUNCATE ON runtime_coding_model_receipts
FOR EACH STATEMENT EXECUTE FUNCTION reject_runtime_decision_checkpoint_mutation();

ALTER TABLE runtime_coding_model_receipts ENABLE ALWAYS TRIGGER runtime_coding_model_receipt_no_mutation;
ALTER TABLE runtime_coding_model_receipts ENABLE ALWAYS TRIGGER runtime_coding_model_receipt_no_truncate;
