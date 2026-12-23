package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/avaargsh/agent-runtime/internal/executionsafety"
	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func verifyKnownReadResultCatalog(ctx context.Context, db harnessCatalogReader) error {
	source, err := migrationFiles.ReadFile("migrations/0025_runtime_known_read_result.up.sql")
	if err != nil {
		return err
	}
	var intact bool
	err = db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_class c WHERE c.oid=to_regclass('runtime_known_read_results') AND c.relkind='r' AND c.relpersistence='p' AND c.relnamespace=current_schema()::regnamespace)
AND (SELECT count(*)=10 AND bool_and(attnotnull) FROM pg_attribute WHERE attrelid=to_regclass('runtime_known_read_results') AND attnum>0 AND NOT attisdropped)
AND (SELECT count(*)=6 AND bool_and(convalidated) FROM pg_constraint WHERE conrelid=to_regclass('runtime_known_read_results') AND contype IN('p','u','f'))
AND (SELECT count(*)=10 AND bool_and(convalidated) FROM pg_constraint WHERE conrelid=to_regclass('runtime_known_read_results') AND contype='c')`).Scan(&intact)
	if err != nil || !intact {
		return fmt.Errorf("known read result catalog drift: %v", err)
	}
	for _, name := range []string{"runtime_known_read_causal_v25", "runtime_known_read_run_fence_v25"} {
		prefix := "CREATE FUNCTION " + name + "() RETURNS trigger\nLANGUAGE plpgsql AS $result$"
		_, body, ok := strings.Cut(string(source), prefix)
		if !ok {
			return fmt.Errorf("missing known read function")
		}
		body, _, ok = strings.Cut(body, "$result$;")
		if !ok {
			return fmt.Errorf("missing known read function end")
		}
		var actual string
		if err = db.QueryRow(ctx, `SELECT prosrc FROM pg_proc WHERE oid=to_regprocedure($1) AND pronamespace=current_schema()::regnamespace AND NOT prosecdef AND NOT proisstrict AND provolatile='v' AND proconfig IS NULL`, name+"()").Scan(&actual); err != nil || actual != body {
			return fmt.Errorf("known read function drift %s: %v", name, err)
		}
	}
	for _, t := range []struct {
		table, name, fn string
		bits            int
		deferred        bool
	}{
		{"runtime_known_read_results", "runtime_known_read_causal_v25", "runtime_known_read_causal_v25()", 5, true},
		{"runtime_known_read_results", "runtime_known_read_no_mutation", "reject_runtime_decision_checkpoint_mutation()", 27, false},
		{"runtime_known_read_results", "runtime_known_read_no_truncate", "reject_runtime_decision_checkpoint_mutation()", 34, false},
		{"runs", "runtime_known_read_run_fence_v25", "runtime_known_read_run_fence_v25()", 19, false},
	} {
		err = db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=to_regclass($1) AND tgname=$2 AND tgfoid=to_regprocedure($3) AND tgtype=$4 AND tgenabled='A' AND NOT tgisinternal AND tgdeferrable=$5 AND tginitdeferred=$5 AND tgnargs=0)`, t.table, t.name, t.fn, t.bits, t.deferred).Scan(&intact)
		if err != nil || !intact {
			return fmt.Errorf("known read trigger drift %s: %v", t.name, err)
		}
	}
	return nil
}

func (s *Store) knownReadTable() (string, error) {
	if s == nil || s.pool == nil {
		return "", run.ErrRepositoryUnavailable
	}
	schema := s.pool.Config().ConnConfig.RuntimeParams["search_path"]
	if schema == "" {
		schema = "public"
	}
	return pgx.Identifier{schema, "runtime_known_read_results"}.Sanitize(), nil
}

func readKnownReadFact(ctx context.Context, q checkpointQueryer, table string, cp run.DecisionCheckpoint, link run.GuardAdmissionCheckpoint) (run.KnownReadFact, error) {
	var fact run.KnownReadFact
	var raw []byte
	err := q.QueryRow(ctx, fmt.Sprintf(`SELECT fact FROM %s WHERE tenant_id=$1 AND run_id=$2::uuid AND runtime_attempt_id=$3::uuid AND turn_id=$4::uuid AND proposal_id=$5 AND operation_id=$6::uuid`, table), cp.TenantID, cp.RunID, cp.AttemptID, cp.TurnID, link.ProposalID, link.OperationID).Scan(&raw)
	if err != nil {
		return fact, err
	}
	if json.Unmarshal(raw, &fact) != nil || !fact.Matches(cp, link) {
		return run.KnownReadFact{}, run.ErrDecisionPreparationDenied
	}
	return fact, nil
}

// ReadCommittedKnownRead recovers a committed local terminal ACK without
// querying Guard or redispatching. Only references are returned to the Worker.
func (s *Store) ReadCommittedKnownRead(ctx context.Context, cp run.DecisionCheckpoint, link run.GuardAdmissionCheckpoint) (run.KnownReadCheckpoint, bool, error) {
	var zero run.KnownReadCheckpoint
	if !link.Matches(cp) || cp.AcceptedDecisionRef.Validate() != nil {
		return zero, false, run.ErrDecisionPreparationDenied
	}
	table, err := s.knownReadTable()
	if err != nil {
		return zero, false, err
	}
	rel, err := s.checkpointRelations()
	if err != nil {
		return zero, false, err
	}
	var status string
	if err = s.pool.QueryRow(ctx, fmt.Sprintf("SELECT status FROM %s WHERE tenant_id=$1 AND run_id=$2::uuid", rel.runs), cp.TenantID, cp.RunID).Scan(&status); err != nil {
		return zero, false, err
	}
	if status == "RUNNING" {
		return zero, false, nil
	}
	if status != "SUCCEEDED" {
		return zero, false, run.ErrDecisionPreparationDenied
	}
	fact, err := readKnownReadFact(ctx, s.pool, table, cp, link)
	if err != nil {
		return zero, false, err
	}
	return fact.Checkpoint(), true, nil
}

// CommitKnownReadResult accepts exclusively a fresh authenticated Guard
// receipt. The Runtime database independently binds it to the current Run,
// immutable Decision acceptance, original linked Proposal and exact Turn.
// The result, Run terminal state and redacted outbox evidence co-commit.
func (s *Store) CommitKnownReadResult(ctx context.Context, cp run.DecisionCheckpoint, link run.GuardAdmissionCheckpoint, receipt run.KnownReadReceipt) (run.KnownReadCheckpoint, error) {
	var zero run.KnownReadCheckpoint
	if ctx == nil || !receipt.KnownReadFact.Matches(cp, link) {
		return zero, run.ErrDecisionPreparationDenied
	}
	table, err := s.knownReadTable()
	if err != nil {
		return zero, err
	}
	rel, err := s.checkpointRelations()
	if err != nil {
		return zero, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	var status string
	err = tx.QueryRow(ctx, fmt.Sprintf("SELECT status FROM %s WHERE tenant_id=$1 AND run_id=$2::uuid FOR UPDATE", rel.runs), cp.TenantID, cp.RunID).Scan(&status)
	if err != nil {
		return zero, err
	}
	if status == "SUCCEEDED" {
		fact, err := readKnownReadFact(ctx, tx, table, cp, link)
		if err != nil || fact.Checkpoint() != receipt.Checkpoint() || fact.Value != receipt.Value || fact.ReceiptID != receipt.ReceiptID || fact.ActionHash != receipt.ActionHash || fact.PermitID != receipt.PermitID || fact.AttemptID != receipt.AttemptID || !fact.ObservedAt.Equal(receipt.ObservedAt) {
			return zero, run.ErrDecisionPreparationDenied
		}
		if err = tx.Commit(ctx); err != nil {
			return zero, err
		}
		return fact.Checkpoint(), nil
	}
	if status != "RUNNING" || !receipt.Current(cp, link, time.Now()) {
		return zero, run.ErrDecisionPreparationDenied
	}
	current, err := readDecisionAuthority(ctx, tx, rel, cp.TenantID, cp.RunID, cp.TurnID, true)
	if err != nil || current.RunID != cp.RunID || current.TurnID != cp.TurnID || current.AttemptID != cp.AttemptID || current.ExecutionID != cp.ExecutionID || current.InputDigest != cp.InputDigest || current.PolicyRevision != cp.PolicyRevision || current.ConfigDigest != cp.ConfigDigest || current.RequestDigest != cp.RequestDigest {
		return zero, run.ErrDecisionPreparationDenied
	}
	schema := s.pool.Config().ConnConfig.RuntimeParams["search_path"]
	if schema == "" {
		schema = "public"
	}
	acceptances := pgx.Identifier{schema, "runtime_decision_acceptances"}.Sanitize()
	var raw []byte
	err = tx.QueryRow(ctx, fmt.Sprintf("SELECT receipt FROM %s WHERE tenant_id=$1 AND run_id=$2::uuid AND turn_id=$3::uuid", acceptances), cp.TenantID, cp.RunID, cp.TurnID).Scan(&raw)
	var accepted run.DecisionContinuationReceipt
	if err != nil || json.Unmarshal(raw, &accepted) != nil || accepted.Validate() != nil || accepted.Authority != current || accepted.DecisionID != cp.DecisionID || accepted.PlanHash != cp.PlanHash || accepted.RecordSHA256 != cp.RecordSHA256 {
		return zero, run.ErrDecisionPreparationDenied
	}
	proposal, err := loadProposal(ctx, tx, cp.TenantID, link.ProposalID, true)
	if err != nil || proposal.RunID != cp.RunID || proposal.TurnID != cp.TurnID || proposal.GuardOperationID != link.OperationID || proposal.State != executionsafety.ProposalSubmittedToGuard || proposal.ToolPolicy.CapabilityID != "sre.metrics.read" || proposal.ToolPolicy.CapabilityVersion != "1.0.0" || proposal.ToolPolicy.EffectClass != executionsafety.EffectReadOnly {
		return zero, run.ErrDecisionPreparationDenied
	}
	fact := receipt.KnownReadFact
	fact.ObservedAt = fact.ObservedAt.UTC()
	encoded, err := json.Marshal(fact)
	if err != nil {
		return zero, err
	}
	if _, err = tx.Exec(ctx, fmt.Sprintf(`INSERT INTO %s(run_id,tenant_id,runtime_attempt_id,turn_id,proposal_id,operation_id,guard_attempt_id,evidence_digest,fact)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb)`, table), cp.RunID, cp.TenantID, cp.AttemptID, cp.TurnID, link.ProposalID, link.OperationID, fact.AttemptID, fact.EvidenceDigest, string(encoded)); err != nil {
		return zero, err
	}
	tag, err := tx.Exec(ctx, fmt.Sprintf("UPDATE %s SET status='SUCCEEDED',updated_at=clock_timestamp() WHERE tenant_id=$1 AND run_id=$2::uuid AND status='RUNNING' AND clock_timestamp()<$3", rel.runs), cp.TenantID, cp.RunID, receipt.ValidUntil)
	if err != nil || tag.RowsAffected() != 1 {
		return zero, run.ErrDecisionPreparationDenied
	}
	event, _ := json.Marshal(fact.Checkpoint())
	outbox := pgx.Identifier{schema, "runtime_outbox"}.Sanitize()
	if _, err = tx.Exec(ctx, fmt.Sprintf(`INSERT INTO %s(outbox_id,tenant_id,aggregate_id,event_type,payload,created_at,available_at) VALUES($1,$2,$3,'RUN_KNOWN_READ_COMMITTED',$4::jsonb,clock_timestamp(),clock_timestamp())`, outbox), uuid.NewString(), cp.TenantID, cp.RunID, string(event)); err != nil {
		return zero, err
	}
	var fresh bool
	if err = tx.QueryRow(ctx, "SELECT clock_timestamp()<$1::timestamptz", receipt.ValidUntil).Scan(&fresh); err != nil || !fresh {
		return zero, run.ErrDecisionPreparationDenied
	}
	if err = tx.Commit(ctx); err != nil {
		return zero, errors.Join(run.ErrRepositoryUnavailable, err)
	}
	return fact.Checkpoint(), nil
}

// LookupIntentKnownReadWithPrincipal exposes only the local known read
// result of the same accepted principal and terminal Run. Generic terminal
// Runs are unchanged. ACP separately revalidates the caller before disclosure.
func (s *Store) LookupIntentKnownReadWithPrincipal(ctx context.Context, command run.IntentStartRequest, principal run.PrincipalSnapshot) (*run.KnownReadSummary, error) {
	receipt, status, err := s.LookupIntentStatusWithPrincipal(ctx, command, principal)
	if err != nil {
		return nil, err
	}
	if status != run.StatusSucceeded {
		return nil, nil
	}
	table, err := s.knownReadTable()
	if err != nil {
		return nil, err
	}
	var raw []byte
	var op, attempt, digest string
	err = s.pool.QueryRow(ctx, fmt.Sprintf("SELECT fact,operation_id::text,guard_attempt_id::text,evidence_digest FROM %s WHERE tenant_id=$1 AND run_id=$2::uuid", table), receipt.TenantID, receipt.RunID).Scan(&raw, &op, &attempt, &digest)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, run.ErrRepositoryUnavailable
	}
	var f run.KnownReadFact
	if json.Unmarshal(raw, &f) != nil || f.SchemaVersion != run.KnownReadResultSchema || f.TenantID != receipt.TenantID || f.RunID != receipt.RunID || f.OperationID != op || f.AttemptID != attempt || f.EvidenceDigest != digest {
		return nil, run.ErrRepositoryUnavailable
	}
	result := run.KnownReadSummary{OperationID: op, AttemptID: attempt, EvidenceDigest: digest, Value: f.Value, ObservedAt: f.ObservedAt.UTC()}
	if !result.Valid() {
		return nil, run.ErrRepositoryUnavailable
	}
	return &result, nil
}
