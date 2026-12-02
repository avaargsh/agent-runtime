package postgres

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/jackc/pgx/v5"
)

var ErrModelReceiptDenied = errors.New("disposable model receipt denied")

// ErrModelReceiptAbsent means the exact checkpoint and delivered start
// matched, but no observation exists. It never authorizes model dispatch.
var ErrModelReceiptAbsent = errors.New("disposable model receipt absent")

var modelOutputDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ModelReceipt stores an observed fixed-model output digest and token count.
// It is not provider attestation, dispatch authorization, or a Run outcome.
type ModelReceipt struct {
	OutputSHA256 string
	OutputTokens int
	RecordedAt   time.Time
}

func validModelCheckpoint(cp run.CodingCheckpoint) bool {
	return cp.AcceptedCodingRef.Validate() == nil && canonicalCancelID(cp.ExecutionID) &&
		canonicalCancelID(cp.AttemptID) && canonicalCancelID(cp.TurnID)
}

func modelReceiptArgs(cp run.CodingCheckpoint) []any {
	return []any{cp.TenantID, cp.RunID, cp.WorkflowID, cp.RunIntentID, cp.RequestDigest,
		cp.ExecutionID, cp.AttemptID, cp.TurnID, cp.InputDigest, cp.PolicyRevision, cp.ConfigDigest}
}

func (s *Store) modelReceiptRelations() (string, string, string, string, error) {
	runs, _, outbox, err := s.runIntentRelations()
	if err != nil {
		return "", "", "", "", run.ErrRepositoryUnavailable
	}
	checkpoints, _ := s.codingCancelRelations()
	schema := s.pool.Config().ConnConfig.RuntimeParams["search_path"]
	if schema == "" {
		schema = "public"
	}
	return runs, outbox, checkpoints, pgx.Identifier{schema, "runtime_coding_model_receipts"}.Sanitize(), nil
}

// The immutable checkpoint carries the full receipt identity. A delivered
// start is a prerequisite for this observation, never permission to dispatch.
const modelReceiptBinding = `
	c.tenant_id=$1 AND c.run_id=$2::uuid AND c.workflow_id=$3
	AND c.run_intent_id=$4::uuid AND c.request_digest=$5 AND c.execution_id=$6::uuid
	AND c.attempt_id=$7::uuid AND c.turn_id=$8::uuid AND c.input_digest=$9
	AND c.policy_revision=$10 AND c.config_digest=$11
	AND EXISTS (SELECT 1 FROM %s o WHERE o.aggregate_id=c.run_id
	  AND o.tenant_id=c.tenant_id AND o.event_type='RUN_START_REQUESTED'
	  AND o.delivered_at IS NOT NULL)
`

// RecordDisposableModelReceipt records only an observation supplied by a
// trusted internal caller. New observations require the v21 pre-call marker;
// exact replay of a legacy v20 observation remains read-only. Neither marker
// nor receipt proves a provider call or authorizes any business outcome.
// The fixed fixture has a 24-token output limit. No network call occurs.
func (s *Store) RecordDisposableModelReceipt(ctx context.Context, cp run.CodingCheckpoint, digest string, tokens int) (ModelReceipt, error) {
	if !validModelCheckpoint(cp) || !modelOutputDigest.MatchString(digest) || tokens < 1 || tokens > 24 {
		return ModelReceipt{}, ErrModelReceiptDenied
	}
	runs, outbox, checkpoints, receipts, err := s.modelReceiptRelations()
	if err != nil {
		return ModelReceipt{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ModelReceipt{}, run.ErrRepositoryUnavailable
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	binding := fmt.Sprintf(modelReceiptBinding, outbox)
	_, err = tx.Exec(ctx, fmt.Sprintf(`
		INSERT INTO %s (run_id, output_sha256, output_tokens)
		SELECT c.run_id, $12, $13 FROM %s c
		JOIN %s r ON r.tenant_id=c.tenant_id AND r.run_id=c.run_id
		WHERE %s AND r.status='QUEUED'
		  AND EXISTS (SELECT 1 FROM %s m WHERE m.run_id=c.run_id
		    AND m.request_profile='fixed-greeting/v1')
		FOR SHARE OF r
		ON CONFLICT (run_id) DO NOTHING
	`, receipts, checkpoints, runs, binding, s.modelRequestRelation()), append(modelReceiptArgs(cp), digest, tokens)...)
	if err != nil {
		return ModelReceipt{}, run.ErrRepositoryUnavailable
	}
	got, err := readModelReceipt(ctx, tx, checkpoints, receipts, binding, cp)
	if errors.Is(err, ErrModelReceiptAbsent) {
		return ModelReceipt{}, ErrModelReceiptDenied
	}
	if err != nil {
		return ModelReceipt{}, err
	}
	if got.OutputSHA256 != digest || got.OutputTokens != tokens {
		return ModelReceipt{}, ErrModelReceiptDenied
	}
	if err := tx.Commit(ctx); err != nil {
		return ModelReceipt{}, run.ErrRepositoryUnavailable
	}
	return got, nil
}

// ReadDisposableModelReceipt replays the exact immutable observation without
// a provider request. Absence never means the provider did not execute.
func (s *Store) ReadDisposableModelReceipt(ctx context.Context, cp run.CodingCheckpoint) (ModelReceipt, error) {
	if !validModelCheckpoint(cp) {
		return ModelReceipt{}, ErrModelReceiptDenied
	}
	_, outbox, checkpoints, receipts, err := s.modelReceiptRelations()
	if err != nil {
		return ModelReceipt{}, err
	}
	return readModelReceipt(ctx, s.pool, checkpoints, receipts, fmt.Sprintf(modelReceiptBinding, outbox), cp)
}

func readModelReceipt(ctx context.Context, q checkpointQueryer, checkpoints, receipts, binding string, cp run.CodingCheckpoint) (ModelReceipt, error) {
	var present bool
	var digest *string
	var tokens *int
	var recorded *time.Time
	err := q.QueryRow(ctx, fmt.Sprintf(`
		SELECT m.run_id IS NOT NULL, m.output_sha256, m.output_tokens, m.recorded_at
		FROM %s c LEFT JOIN %s m USING (run_id) WHERE %s
	`, checkpoints, receipts, binding), modelReceiptArgs(cp)...).Scan(&present, &digest, &tokens, &recorded)
	if errors.Is(err, pgx.ErrNoRows) {
		return ModelReceipt{}, ErrModelReceiptDenied
	}
	if err != nil {
		return ModelReceipt{}, run.ErrRepositoryUnavailable
	}
	if !present {
		return ModelReceipt{}, ErrModelReceiptAbsent
	}
	if digest == nil || tokens == nil || recorded == nil || !modelOutputDigest.MatchString(*digest) ||
		*tokens < 1 || *tokens > 24 || recorded.IsZero() {
		return ModelReceipt{}, run.ErrRepositoryUnavailable
	}
	return ModelReceipt{OutputSHA256: *digest, OutputTokens: *tokens, RecordedAt: *recorded}, nil
}

// ModelObservationState describes persisted observations, not Run status,
// provider execution or dispatch permission.
type ModelObservationState string

const (
	ModelObservationUnrecorded     ModelObservationState = "UNRECORDED"
	ModelObservationUnknown        ModelObservationState = "UNKNOWN"
	ModelObservationRecorded       ModelObservationState = "RECORDED"
	ModelObservationLegacyRecorded ModelObservationState = "LEGACY_RECORDED"
)

// ModelObservation is a point-in-time local evidence projection. A zero
// Receipt accompanies UNRECORDED/UNKNOWN; neither proves no provider effect.
type ModelObservation struct {
	State   ModelObservationState
	Receipt ModelReceipt
}

// InspectDisposableModelObservation reads the exact checkpoint, reservation
// and receipt in a single PostgreSQL statement snapshot. It performs no
// writes or network calls and cannot authorize a retry or a business outcome.
func (s *Store) InspectDisposableModelObservation(ctx context.Context, cp run.CodingCheckpoint) (ModelObservation, error) {
	if !validModelCheckpoint(cp) {
		return ModelObservation{}, ErrModelReceiptDenied
	}
	_, outbox, checkpoints, receipts, err := s.modelReceiptRelations()
	if err != nil {
		return ModelObservation{}, err
	}
	var profile, digest *string
	var tokens *int
	var recorded *time.Time
	err = s.pool.QueryRow(ctx, fmt.Sprintf(`
		SELECT q.request_profile, m.output_sha256, m.output_tokens, m.recorded_at
		FROM %s c LEFT JOIN %s q USING (run_id)
		LEFT JOIN %s m USING (run_id) WHERE %s
	`, checkpoints, s.modelRequestRelation(), receipts, fmt.Sprintf(modelReceiptBinding, outbox)), modelReceiptArgs(cp)...).
		Scan(&profile, &digest, &tokens, &recorded)
	if errors.Is(err, pgx.ErrNoRows) {
		return ModelObservation{}, ErrModelReceiptDenied
	}
	if err != nil {
		return ModelObservation{}, run.ErrRepositoryUnavailable
	}
	if profile != nil && *profile != "fixed-greeting/v1" {
		return ModelObservation{}, run.ErrRepositoryUnavailable
	}
	if digest == nil && tokens == nil && recorded == nil {
		state := ModelObservationUnrecorded
		if profile != nil {
			state = ModelObservationUnknown
		}
		return ModelObservation{State: state}, nil
	}
	if digest == nil || tokens == nil || recorded == nil || !modelOutputDigest.MatchString(*digest) ||
		*tokens < 1 || *tokens > 24 || recorded.IsZero() {
		return ModelObservation{}, run.ErrRepositoryUnavailable
	}
	state := ModelObservationRecorded
	if profile == nil {
		state = ModelObservationLegacyRecorded
	}
	return ModelObservation{
		State:   state,
		Receipt: ModelReceipt{OutputSHA256: *digest, OutputTokens: *tokens, RecordedAt: *recorded},
	}, nil
}
