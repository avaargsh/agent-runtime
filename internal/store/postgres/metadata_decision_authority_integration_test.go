package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/google/uuid"
)

func TestMetadataDecisionAuthorityReadsOnlyCurrentMetadataCheckpoint(t *testing.T) {
	for _, scenario := range []string{"newer turn", "cancelled", "open breaker", "SRE input"} {
		t.Run(scenario, func(t *testing.T) {
			pool, store := newTestStore(t)
			ctx := context.Background()
			command := testIntent()
			command.Input = metadataCheckpointInput()
			if scenario == "SRE input" {
				command.Input = []byte(`{"objective":"sre_incident_triage","service":"payments","signal":"errors"}`)
			}
			principal := trustedSnapshot()
			principal.ActorID = principal.SubjectID
			receipt, err := store.AcceptIntentWithPrincipal(ctx, command, principal)
			if err != nil {
				t.Fatal(err)
			}
			ref := run.AcceptedDecisionRef{TenantID: receipt.TenantID, RunID: receipt.RunID, WorkflowID: receipt.WorkflowID, RunIntentID: receipt.RunIntentID, RequestDigest: receipt.RequestDigest}
			const execution = "11111111-2222-4333-8444-555555555555"
			assertDenied := func(tenant, runID, turn string) {
				t.Helper()
				got, err := store.GetMetadataDecisionAuthority(ctx, tenant, runID, turn)
				if err == nil || got != (run.MetadataDecisionAuthority{}) {
					t.Fatalf("unexpected metadata authority: %+v %v", got, err)
				}
			}
			assertDenied(ref.TenantID, ref.RunID, execution)
			if scenario == "SRE input" {
				cp, err := store.PrepareAcceptedDecision(ctx, ref, execution)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := store.GetDecisionAuthority(ctx, ref.TenantID, ref.RunID, cp.TurnID); err != nil {
					t.Fatalf("SRE positive control failed: %v", err)
				}
				assertDenied(ref.TenantID, ref.RunID, cp.TurnID)
				return
			}
			cp, err := store.PrepareAcceptedMetadataDecision(ctx, ref, execution)
			if err != nil {
				t.Fatal(err)
			}
			want, err := run.DigestMetadataDecisionInput(command.Input)
			if err != nil {
				t.Fatal(err)
			}
			a, err := postgres.New(pool).GetMetadataDecisionAuthority(ctx, ref.TenantID, ref.RunID, cp.TurnID)
			if err != nil || a.Validate() != nil || a.SchemaVersion != run.MetadataDecisionAuthoritySchema ||
				a.InputDigest != want || a.TenantID != ref.TenantID || a.RunID != ref.RunID ||
				a.RunIntentID != ref.RunIntentID || a.RequestDigest != ref.RequestDigest || a.WorkflowID != ref.WorkflowID ||
				a.ExecutionID != cp.ExecutionID || a.AttemptID != cp.AttemptID || a.TurnID != cp.TurnID ||
				a.AgentID != command.AgentID || a.AgentReleaseID != command.AgentReleaseID || a.SessionID != command.SessionID ||
				a.ProjectID != principal.ProjectID || a.SubjectID != principal.SubjectID || a.ActorID != principal.ActorID ||
				a.ConfigDigest != principal.ConfigDigest || a.PolicyRevision != principal.PolicyRevision {
				t.Fatalf("metadata checkpoint binding unavailable: %+v %v", a, err)
			}
			if legacy, err := store.GetDecisionAuthority(ctx, ref.TenantID, ref.RunID, cp.TurnID); err == nil || legacy != (run.DecisionAuthority{}) {
				t.Fatal("SRE reader accepted Metadata")
			}
			assertDenied("other-tenant", ref.RunID, cp.TurnID)
			assertDenied(ref.TenantID, uuid.NewString(), cp.TurnID)
			assertDenied(ref.TenantID, ref.RunID, uuid.NewString())
			switch scenario {
			case "newer turn":
				newer, err := store.GetOrCreateTemporalTurn(ctx, ref.TenantID, ref.RunID, ref.WorkflowID, execution, 2)
				if err != nil {
					t.Fatal(err)
				}
				assertDenied(ref.TenantID, ref.RunID, newer.TurnID)
			case "cancelled":
				if err := store.CancelPreparedDecision(ctx, ref, execution); err != nil {
					t.Fatal(err)
				}
			case "open breaker":
				b, err := store.GetRunBreaker(ctx, ref.TenantID, ref.RunID)
				if err != nil {
					t.Fatal(err)
				}
				opened, err := b.Trip("UNAUTHORIZED_EGRESS", "metadata-authority-test", b.UpdatedAt.Add(time.Second))
				if err != nil {
					t.Fatal(err)
				}
				if err := store.CompareAndSwapBreaker(ctx, b.Version, opened); err != nil {
					t.Fatal(err)
				}
			}
			got, err := store.GetMetadataDecisionAuthority(ctx, ref.TenantID, ref.RunID, cp.TurnID)
			if !errors.Is(err, run.ErrDecisionPreparationDenied) || got != (run.MetadataDecisionAuthority{}) {
				t.Fatalf("stale metadata observation: %+v %v", got, err)
			}
		})
	}
}
