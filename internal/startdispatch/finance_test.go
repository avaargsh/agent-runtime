package startdispatch

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
)

type financeDispatchFixture struct {
	events                    []string
	lease                     postgres.RuntimeStartLease
	found                     bool
	startErr, bindErr, ackErr error
}

const financeTestExecution = "98e5ca39-1427-4719-bdba-e31a188dea60"

func (f *financeDispatchFixture) ClaimFinanceRuntimeStart(context.Context, string, time.Duration) (postgres.RuntimeStartLease, bool, error) {
	f.events = append(f.events, "claim")
	return f.lease, f.found, nil
}
func (f *financeDispatchFixture) AcknowledgeFinanceRuntimeStart(context.Context, postgres.RuntimeStartLease) error {
	f.events = append(f.events, "ack")
	return f.ackErr
}
func (f *financeDispatchFixture) ReleaseFinanceRuntimeStart(context.Context, postgres.RuntimeStartLease, time.Duration) error {
	f.events = append(f.events, "release")
	return nil
}
func (f *financeDispatchFixture) GetOrCreateTemporalTurn(_ context.Context, tenantID, runID, workflowID, execution string, turnIndex int32) (run.TemporalTurnIdentity, error) {
	f.events = append(f.events, "bind")
	const turn = "322497ec-53a3-474a-84f2-a25aadca6c69"
	return run.TemporalTurnIdentity{TenantID: tenantID, RunID: runID, WorkflowID: workflowID, TemporalExecutionID: execution,
		RunAttemptID: "b0a07d66-8b6d-464c-a89f-f46f014d611d", TurnID: turn, InvocationID: turn, TurnIndex: turnIndex, AttemptGeneration: 1, BreakerEpoch: 1}, f.bindErr
}
func (f *financeDispatchFixture) Start(context.Context, postgres.RuntimeStartLease) (string, error) {
	f.events = append(f.events, "start")
	return financeTestExecution, f.startErr
}
func (f *financeDispatchFixture) Inspect(context.Context, postgres.RuntimeStartLease) (string, error) {
	f.events = append(f.events, "inspect")
	return financeTestExecution, f.startErr
}

func TestDispatchFinanceOnceFencesOrdering(t *testing.T) {
	uncertain := errors.New("test uncertain")
	for _, tc := range []struct {
		name             string
		attempt          int32
		empty            bool
		start, bind, ack error
		events           []string
		delivered        bool
	}{
		{name: "empty", empty: true, events: []string{"claim"}},
		{name: "first", attempt: 1, events: []string{"claim", "start", "bind", "ack"}, delivered: true},
		{name: "recovery", attempt: 2, events: []string{"claim", "inspect", "bind", "ack"}, delivered: true},
		{name: "unverified", attempt: 2, start: uncertain, events: []string{"claim", "inspect", "release"}},
		{name: "bind failed", attempt: 1, bind: uncertain, events: []string{"claim", "start", "bind", "release"}},
		{name: "ACK failed", attempt: 2, ack: uncertain, events: []string{"claim", "inspect", "bind", "ack"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &financeDispatchFixture{found: !tc.empty, startErr: tc.start, bindErr: tc.bind, ackErr: tc.ack, lease: postgres.RuntimeStartLease{
				TenantID: "tenant", RunID: "bce00d00-7cd7-4136-bc93-a0299f340167",
				WorkflowID:  "agent-run/v1/bce00d00-7cd7-4136-bc93-a0299f340167",
				RunIntentID: "eac0edb4-4c95-4e57-b4ec-405dc19a2314", RequestDigest: "sha256:" + strings.Repeat("a", 64), Owner: "worker", Attempt: tc.attempt,
			}}
			got, err := DispatchFinanceOnce(context.Background(), f, f, "worker", time.Minute, time.Second)
			wantErr := errors.Join(tc.start, tc.bind, tc.ack)
			if !slices.Equal(f.events, tc.events) || got.Delivered != tc.delivered || got.Found == tc.empty ||
				(wantErr == nil && err != nil) || (wantErr != nil && !errors.Is(err, uncertain)) {
				t.Fatalf("unexpected dispatch: %+v / %v / %v", got, f.events, err)
			}
			if tc.ack != nil && (got.ExecutionID == "" || got.AttemptID == "" || got.TurnID == "") {
				t.Fatal("uncertain ACK lost the already-bound identity")
			}
		})
	}
}
