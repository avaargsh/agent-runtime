package postgres_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/activities"
	"github.com/avaargsh/agent-runtime/internal/run"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/google/uuid"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/worker"
	"go.temporal.io/sdk/workflow"
)

// Test-only harness: returning a checkpoint terminates this test Workflow,
// not the business Run. Do not register it in a deployed worker.
func metadataPreparationProbe(ctx workflow.Context, ref run.AcceptedDecisionRef) (run.DecisionCheckpoint, error) {
	ctx = workflow.WithActivityOptions(ctx, workflow.ActivityOptions{StartToCloseTimeout: 10 * time.Second, ScheduleToCloseTimeout: 30 * time.Second})
	var checkpoint run.DecisionCheckpoint
	err := workflow.ExecuteActivity(ctx, "PrepareAcceptedMetadataDecision", ref).Get(ctx, &checkpoint)
	return checkpoint, err
}

func TestMetadataPreparationActivityRealTemporal(t *testing.T) {
	if os.Getenv("RUNTIME_TEMPORAL_INTEGRATION") != "1" {
		t.Skip("real Temporal and PostgreSQL CI only")
	}
	if os.Getenv("TEST_DATABASE_URL") == "" {
		t.Fatal("real Temporal test requires PostgreSQL")
	}
	pool, store := newTestStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	server, err := testsuite.StartDevServer(ctx, testsuite.DevServerOptions{
		CachedDownload: testsuite.CachedDownload{Version: "v1.10.0"},
		DBFilename:     filepath.Join(t.TempDir(), "history.db"), LogLevel: "error",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	c := server.Client()
	defer c.Close()
	preparation := &activities.MetadataDecisionPreparation{Store: store}
	for _, tc := range []struct {
		name, workflowType, queue string
		wrongRef                  bool
	}{
		{"correct", activities.MetadataPreparationWorkflow, activities.MetadataPreparationQueue, false},
		{"wrong workflow", "AcceptedDecisionV1", activities.MetadataPreparationQueue, false},
		{"wrong queue", activities.MetadataPreparationWorkflow, "runtime-accepted-decision-development-v1", false},
		{"wrong correlation", activities.MetadataPreparationWorkflow, activities.MetadataPreparationQueue, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			command := testIntent()
			command.RunIntentID = uuid.NewString()
			command.Input = metadataCheckpointInput()
			receipt, err := store.AcceptIntentWithPrincipal(ctx, command, trustedSnapshot())
			if err != nil {
				t.Fatal(err)
			}
			ref := run.AcceptedDecisionRef{TenantID: receipt.TenantID, RunID: receipt.RunID, WorkflowID: receipt.WorkflowID, RunIntentID: receipt.RunIntentID, RequestDigest: receipt.RequestDigest}
			w := worker.New(c, tc.queue, worker.Options{})
			w.RegisterWorkflowWithOptions(metadataPreparationProbe, workflow.RegisterOptions{Name: tc.workflowType})
			w.RegisterActivityWithOptions(preparation.PrepareAcceptedMetadataDecision, activity.RegisterOptions{Name: "PrepareAcceptedMetadataDecision"})
			if err := w.Start(); err != nil {
				t.Fatal(err)
			}
			defer w.Stop()
			workflowID := ref.WorkflowID
			if tc.wrongRef {
				workflowID += "-wrong"
			}
			execution, err := c.ExecuteWorkflow(ctx, client.StartWorkflowOptions{ID: workflowID, TaskQueue: tc.queue, WorkflowExecutionTimeout: 40 * time.Second}, tc.workflowType, ref)
			if err != nil {
				t.Fatal(err)
			}
			var got run.DecisionCheckpoint
			err = execution.Get(ctx, &got)
			var checkpoints int
			if countErr := pool.QueryRow(ctx, "SELECT count(*) FROM runtime_decision_checkpoints WHERE run_id=$1::uuid", ref.RunID).Scan(&checkpoints); countErr != nil {
				t.Fatal(countErr)
			}
			if tc.name != "correct" {
				var denial *temporal.ApplicationError
				if !errors.As(err, &denial) || denial.Type() != "METADATA_PREPARATION_DENIED" || !denial.NonRetryable() || checkpoints != 0 {
					t.Fatalf("wrong context committed: %v %d", err, checkpoints)
				}
				return
			}
			want, digestErr := run.DigestMetadataDecisionInput(command.Input)
			if err != nil || digestErr != nil || checkpoints != 1 || got.AcceptedDecisionRef != ref || got.ExecutionID != execution.GetRunID() || got.InputDigest != want || got.Phase != run.DecisionWaitingAuthority {
				t.Fatalf("incorrect persisted checkpoint: %+v %v %v", got, err, digestErr)
			}
			replay, err := postgres.New(pool).PrepareAcceptedMetadataDecision(ctx, ref, execution.GetRunID())
			if err != nil || replay != got {
				t.Fatalf("replay changed checkpoint: %v", err)
			}
		})
	}
}
