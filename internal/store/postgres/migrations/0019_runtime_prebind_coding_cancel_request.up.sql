-- A request can precede the checkpoint; the immutable Run stays authoritative.
ALTER TABLE runtime_coding_cancel_requests
    DROP CONSTRAINT runtime_coding_cancel_requests_run_id_fkey,
    ADD CONSTRAINT runtime_coding_cancel_requests_run_id_fkey
        FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE RESTRICT;
