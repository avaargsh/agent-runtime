package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/avaargsh/agent-runtime/internal/decision"
	"github.com/avaargsh/agent-runtime/internal/tracecontext"
	"github.com/avaargsh/agent-runtime/internal/workflows"
	"github.com/google/uuid"
	"go.temporal.io/sdk/client"
)

func main() {
	if err := runStarter(os.Args[1:], os.Getenv, os.Stdout, os.Stderr, executeSample); err != nil {
		log.Fatal(err)
	}
}

// runStarter resolves the sample Run and Workflow IDs, prints them, then
// starts the workflow. A malformed override is returned before start is called,
// so Temporal is not contacted.
func runStarter(args []string, getenv func(string) string, out, errOut io.Writer, start func(runID, workflowID string) error) error {
	runID, workflowID, err := prepareRun(args, getenv, errOut)
	if err != nil {
		return err
	}
	if out == nil {
		out = io.Discard
	}
	if _, err := fmt.Fprintf(out, "run_id=%s\nworkflow_id=%s\n", runID, workflowID); err != nil {
		return err
	}
	return start(runID, workflowID)
}

// prepareRun resolves the sample Run ID and its canonical Workflow ID.
func prepareRun(args []string, getenv func(string) string, errOut io.Writer) (string, string, error) {
	override, err := runIDOverride(args, getenv, errOut)
	if err != nil {
		return "", "", err
	}
	runID, err := resolveRunID(override)
	if err != nil {
		return "", "", err
	}
	workflowID, err := workflows.WorkflowID(runID)
	if err != nil {
		return "", "", err
	}
	return runID, workflowID, nil
}

// runIDOverride reads -run-id, then RUN_ID. An empty result means generate.
func runIDOverride(args []string, getenv func(string) string, errOut io.Writer) (string, error) {
	if errOut == nil {
		errOut = io.Discard
	}
	fs := flag.NewFlagSet("starter", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var fromFlag string
	fs.StringVar(&fromFlag, "run-id", "", "Run ID override (UUID). Falls back to RUN_ID, or a generated UUID when unset")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if fromFlag != "" {
		return fromFlag, nil
	}
	if getenv != nil {
		if fromEnv := getenv("RUN_ID"); fromEnv != "" {
			return fromEnv, nil
		}
	}
	return "", nil
}

// resolveRunID returns a new RFC 4122 UUID when override is empty. A provided
// value must pass uuid.Parse, the same parser Store.GetRunIdentity uses when
// the Worker resolves a Run. Failure is returned to the caller before any
// Temporal client is created.
func resolveRunID(override string) (string, error) {
	if override == "" {
		return uuid.NewString(), nil
	}
	if _, err := uuid.Parse(override); err != nil {
		return "", fmt.Errorf("malformed Run ID %q: %w", override, err)
	}
	return override, nil
}

func executeSample(runID, workflowID string) error {
	addr := os.Getenv("TEMPORAL_ADDRESS")
	if addr == "" {
		addr = "127.0.0.1:7233"
	}
	c, err := client.Dial(tracecontext.ClientOptions(addr))
	if err != nil {
		return err
	}
	defer c.Close()
	turn := decision.Turn{
		ProtocolVersion: "v0.1",
		InvocationID:    "demo-inv-1",
		TenantID:        "demo",
		AgentID:         "demo-agent",
		RunID:           runID,
		TurnID:          "demo-turn-1",
		UserInput:       "hello",
	}
	we, err := c.ExecuteWorkflow(context.Background(), client.StartWorkflowOptions{
		ID: workflowID, TaskQueue: workflows.Queue,
	}, workflows.Run, turn)
	if err != nil {
		return err
	}
	var result decision.Result
	if err := we.Get(context.Background(), &result); err != nil {
		return err
	}
	fmt.Println(result.Text)
	return nil
}
