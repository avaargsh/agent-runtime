package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
)

const financePreparationFixture = `{"schema":"data-agent.finance-query.v1","query":{"semanticRelease":"finance-v1","definitionHash":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","contextProjectionDigest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","metricIds":["revenue"],"groupBy":[],"filters":{},"periodStart":"2026-10-01T00:00:00Z","periodEnd":"2026-11-01T00:00:00Z"}}`

func TestFinancePreparationReadsOnlyDeliveredBoundRun(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		allowed     bool
	}{
		{"typed_input", financePreparationFixture, true},
		{"routing_only", `{"schema":"data-agent.finance-query.v1"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool, store := newTestStore(t)
			ctx := context.Background()
			req := testIntent()
			req.Input = []byte(tc.input)
			principal := trustedSnapshot()
			receipt, err := store.AcceptIntentWithPrincipal(ctx, req, principal)
			if err != nil {
				t.Fatal(err)
			}
			ref := run.AcceptedDecisionRef{TenantID: receipt.TenantID, RunID: receipt.RunID, WorkflowID: receipt.WorkflowID,
				RunIntentID: receipt.RunIntentID, RequestDigest: receipt.RequestDigest}
			const execution = "98e5ca39-1427-4719-bdba-e31a188dea60"
			deny := func(ref run.AcceptedDecisionRef, exec string) {
				t.Helper()
				got, err := store.LoadFinancePreparation(ctx, ref, exec)
				if !errors.Is(err, postgres.ErrFinancePreparationDenied) || got.Query != nil || got.Identity.RunID != "" {
					t.Fatalf("unexpected preparation disclosure: %v", err)
				}
			}
			deny(ref, execution)
			lease, found, err := store.ClaimFinanceRuntimeStart(ctx, "preparation-test", time.Minute)
			if err != nil || !found {
				t.Fatalf("claim: %v %v", found, err)
			}
			bound, err := store.GetOrCreateTemporalTurn(ctx, ref.TenantID, ref.RunID, ref.WorkflowID, execution, 1)
			if err != nil {
				t.Fatal(err)
			}
			deny(ref, execution) // identity alone does not prove delivered start.
			if err := store.AcknowledgeFinanceRuntimeStart(ctx, lease); err != nil {
				t.Fatal(err)
			}
			if tc.allowed {
				got, err := postgres.New(pool).LoadFinancePreparation(ctx, ref, execution)
				if err != nil || got.Turn != bound || got.Principal != principal ||
					got.Identity.AgentReleaseID != req.AgentReleaseID || !json.Valid(got.Query) {
					t.Fatalf("preparation binding mismatch: %v", err)
				}
				var q map[string]json.RawMessage
				if json.Unmarshal(got.Query, &q) != nil || string(q["semanticRelease"]) != `"finance-v1"` {
					t.Fatal("persisted typed query not projected")
				}
				wrong := ref
				wrong.TenantID += "-other"
				deny(wrong, execution)
				wrong = ref
				wrong.RequestDigest = "sha256:" + strings.Repeat("f", 64)
				deny(wrong, execution)
				deny(ref, "11111111-1111-4111-8111-111111111111")
			} else {
				deny(ref, execution)
			}
			var status string
			var attempts, turns, checkpoints int
			err = pool.QueryRow(ctx, `SELECT status,
				(SELECT count(*) FROM runtime_run_attempts),
				(SELECT count(*) FROM runtime_decision_turns),
				(SELECT count(*) FROM runtime_decision_checkpoints)
				FROM runs WHERE run_id=$1::uuid`, ref.RunID).Scan(&status, &attempts, &turns, &checkpoints)
			if err != nil || status != "QUEUED" || attempts != 1 || turns != 1 || checkpoints != 0 {
				t.Fatalf("read changed durable state: %s %d/%d/%d %v", status, attempts, turns, checkpoints, err)
			}
		})
	}
}
