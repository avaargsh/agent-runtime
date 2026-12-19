-- Immutable Workspace metadata per Turn; no artifact bytes or authority.
-- Registered only after the v23 Finance start profile has been attested.
CREATE TABLE runtime_workspace_checkpoints (
    turn_id UUID PRIMARY KEY,
    checkpoint BYTEA NOT NULL CHECK (octet_length(checkpoint) BETWEEN 1 AND 1024),
    FOREIGN KEY (turn_id) REFERENCES runtime_decision_turns (turn_id) ON DELETE RESTRICT
);

CREATE TRIGGER runtime_workspace_checkpoint_no_mutation
BEFORE UPDATE OR DELETE ON runtime_workspace_checkpoints
FOR EACH ROW EXECUTE FUNCTION reject_runtime_decision_checkpoint_mutation();

CREATE TRIGGER runtime_workspace_checkpoint_no_truncate
BEFORE TRUNCATE ON runtime_workspace_checkpoints
FOR EACH STATEMENT EXECUTE FUNCTION reject_runtime_decision_checkpoint_mutation();

ALTER TABLE runtime_workspace_checkpoints ENABLE ALWAYS TRIGGER runtime_workspace_checkpoint_no_mutation;
ALTER TABLE runtime_workspace_checkpoints ENABLE ALWAYS TRIGGER runtime_workspace_checkpoint_no_truncate;
