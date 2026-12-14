package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/audit"
	"github.com/avaargsh/agent-runtime/internal/securitycontext"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
)

func TestHistoricalFailureObservationExactArchiveBinding(t *testing.T) {
	pool, store, receipt := runningPrincipalRun(t)
	ctx := context.Background()
	turn, err := store.GetOrCreateTemporalTurn(ctx, receipt.TenantID, receipt.RunID, receipt.WorkflowID, guardAuthorityExecutionID, 1)
	if err != nil {
		t.Fatal(err)
	}
	p, input := trustedSnapshot(), testIntent()
	ref := postgres.FailureObservationRef{
		TenantID: receipt.TenantID, ProjectID: p.ProjectID, SubjectID: p.SubjectID,
		RunIntentID: receipt.RunIntentID, RequestDigest: receipt.RequestDigest, RunID: receipt.RunID,
		AttemptID: turn.RunAttemptID, TurnID: turn.TurnID, EventID: "failure-1",
	}
	identity, err := securitycontext.New(securitycontext.Claims{
		TenantID: ref.TenantID, SubjectID: ref.SubjectID, ActorID: p.ActorID,
		AgentID: input.AgentID, AgentReleaseID: input.AgentReleaseID, SessionID: input.SessionID,
		RunID: ref.RunID, RunAttemptID: ref.AttemptID, TurnID: ref.TurnID, PolicyRevision: p.PolicyRevision,
	})
	if err != nil {
		t.Fatal(err)
	}
	event := audit.Event{
		EventID: ref.EventID, OccurredAt: time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC),
		Type: audit.EventModelRequestFailed, Outcome: audit.OutcomeFailed, Identity: identity,
		Source: "model-adapter", Action: "never-return-test-marker",
	}
	if err := store.Append(ctx, event); err != nil {
		t.Fatal(err)
	}
	got, err := store.ReadHistoricalFailureObservation(ctx, ref)
	if err != nil || got.Reference != ref || got.Kind != audit.FailureModelRequest ||
		got.EventType != event.Type || got.Outcome != event.Outcome ||
		!got.OccurredAt.Equal(event.OccurredAt) || got.PolicyRevision != p.PolicyRevision ||
		len(got.ArchivePayloadDigest) != 71 || !strings.HasPrefix(got.ArchivePayloadDigest, "sha256:") {
		t.Fatalf("historical observation: %+v err=%v", got, err)
	}
	raw, err := json.Marshal(got)
	if err != nil || strings.Contains(string(raw), "never-return-test-marker") {
		t.Fatalf("raw event payload leaked: %s err=%v", raw, err)
	}

	// A later turn must not invalidate a historical observation or grant it
	// current execution authority. A fresh Store must read the same digest.
	if _, err := store.GetOrCreateTemporalTurn(ctx, receipt.TenantID, receipt.RunID, receipt.WorkflowID, guardAuthorityExecutionID, 2); err != nil {
		t.Fatal(err)
	}
	if err := store.Append(ctx, event); err != nil {
		t.Fatal(err)
	}
	again, err := postgres.New(pool).ReadHistoricalFailureObservation(ctx, ref)
	if err != nil || again != got {
		t.Fatalf("historical replay changed: %+v err=%v", again, err)
	}

	const otherUUID = "99999999-9999-4999-8999-999999999999"
	for _, tc := range []struct {
		name   string
		mutate func(*postgres.FailureObservationRef)
	}{
		{"tenant", func(r *postgres.FailureObservationRef) { r.TenantID = "other-tenant" }},
		{"project", func(r *postgres.FailureObservationRef) { r.ProjectID = "other-project" }},
		{"subject", func(r *postgres.FailureObservationRef) { r.SubjectID = "other-subject" }},
		{"intent", func(r *postgres.FailureObservationRef) { r.RunIntentID = otherUUID }},
		{"request", func(r *postgres.FailureObservationRef) { r.RequestDigest = "sha256:" + strings.Repeat("c", 64) }},
		{"run", func(r *postgres.FailureObservationRef) { r.RunID = otherUUID }},
		{"attempt", func(r *postgres.FailureObservationRef) { r.AttemptID = otherUUID }},
		{"turn", func(r *postgres.FailureObservationRef) { r.TurnID = otherUUID }},
		{"event", func(r *postgres.FailureObservationRef) { r.EventID = "other-event" }},
		{"malformed", func(r *postgres.FailureObservationRef) { r.RunID = "not-uuid" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := ref
			tc.mutate(&changed)
			if got, err := store.ReadHistoricalFailureObservation(ctx, changed); !errors.Is(err, postgres.ErrFailureObservationDenied) || got != (postgres.HistoricalFailureObservation{}) {
				t.Fatalf("changed reference exposed observation: %+v err=%v", got, err)
			}
		})
	}
	for _, tc := range []struct {
		name   string
		mutate func(*audit.Event)
	}{
		{"wrong-outcome", func(e *audit.Event) { e.Outcome = audit.OutcomeSucceeded }},
		{"wrong-type", func(e *audit.Event) { e.Type = audit.EventModelResponseReceived }},
		{"wrong-actor", func(e *audit.Event) {
			claims := e.Identity.Claims()
			claims.ActorID = "other-actor"
			e.Identity, _ = securitycontext.New(claims)
		}},
		{"wrong-policy", func(e *audit.Event) {
			claims := e.Identity.Claims()
			claims.PolicyRevision = "other-policy"
			e.Identity, _ = securitycontext.New(claims)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := event
			changed.EventID = tc.name
			tc.mutate(&changed)
			if err := store.Append(ctx, changed); err != nil {
				t.Fatal(err)
			}
			selector := ref
			selector.EventID = changed.EventID
			if got, err := store.ReadHistoricalFailureObservation(ctx, selector); !errors.Is(err, postgres.ErrFailureObservationDenied) || got != (postgres.HistoricalFailureObservation{}) {
				t.Fatalf("invalid archived event exposed: %+v err=%v", got, err)
			}
		})
	}
}
