package main

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/avaargsh/agent-runtime/internal/workflows"
	"github.com/google/uuid"
)

func TestDefaultRunIDPassesWorkerParser(t *testing.T) {
	var out bytes.Buffer
	var runID, workflowID string
	err := runStarter(nil, func(string) string { return "" }, &out, io.Discard, func(id, wf string) error {
		runID, workflowID = id, wf
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Store.GetRunIdentity rejects a Run ID that uuid.Parse rejects.
	parsed, err := uuid.Parse(runID)
	if err != nil {
		t.Fatalf("worker Run ID parser rejected default %q: %v", runID, err)
	}
	if parsed.Version() != 4 || parsed.Variant() != uuid.RFC4122 || parsed.String() != runID {
		t.Fatalf("default Run ID %q is not a canonical RFC 4122 v4 UUID", runID)
	}
	wantWorkflow, err := workflows.WorkflowID(runID)
	if err != nil {
		t.Fatal(err)
	}
	if workflowID != wantWorkflow || workflowID != "agent-run/v1/"+runID {
		t.Fatalf("workflow ID = %q, want %q", workflowID, wantWorkflow)
	}
	wantOut := "run_id=" + runID + "\nworkflow_id=" + workflowID + "\n"
	if out.String() != wantOut {
		t.Fatalf("output = %q, want %q", out.String(), wantOut)
	}
	if runID == "demo-run-1" {
		t.Fatal("default Run ID is still demo-run-1")
	}
}

func TestMalformedRunIDOverrideRejectedBeforeTemporal(t *testing.T) {
	overrides := []string{"demo-run-1", "not-a-uuid", "11111111-1111-4111-8111"}
	for _, override := range overrides {
		t.Run(override, func(t *testing.T) {
			if _, err := uuid.Parse(override); err == nil {
				t.Fatalf("fixture %q unexpectedly passes the worker Run ID parser", override)
			}
			assertRejectedBeforeStart(t, []string{"-run-id", override}, func(string) string { return "" })
			assertRejectedBeforeStart(t, nil, func(key string) string {
				if key == "RUN_ID" {
					return override
				}
				return ""
			})
		})
	}
}

func TestValidRunIDOverrideFromFlagOrEnv(t *testing.T) {
	const id = "11111111-1111-4111-8111-111111111111"
	if _, err := uuid.Parse(id); err != nil {
		t.Fatal(err)
	}

	var fromFlag, flagWorkflow string
	err := runStarter([]string{"-run-id", id}, func(key string) string {
		if key == "RUN_ID" {
			return "demo-run-1"
		}
		return ""
	}, io.Discard, io.Discard, func(runID, workflowID string) error {
		fromFlag, flagWorkflow = runID, workflowID
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if fromFlag != id || flagWorkflow != "agent-run/v1/"+id {
		t.Fatalf("flag override = run %q workflow %q", fromFlag, flagWorkflow)
	}

	var fromEnv string
	err = runStarter(nil, func(key string) string {
		if key == "RUN_ID" {
			return id
		}
		return ""
	}, io.Discard, io.Discard, func(runID, _ string) error {
		fromEnv = runID
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if fromEnv != id {
		t.Fatalf("env override = %q, want %q", fromEnv, id)
	}
}

func assertRejectedBeforeStart(t *testing.T, args []string, getenv func(string) string) {
	t.Helper()
	var out bytes.Buffer
	started := false
	err := runStarter(args, getenv, &out, io.Discard, func(string, string) error {
		started = true
		return nil
	})
	if started {
		t.Fatal("malformed Run ID contacted Temporal")
	}
	if out.Len() != 0 {
		t.Fatalf("malformed Run ID produced output %q", out.String())
	}
	if err == nil || !strings.Contains(err.Error(), "malformed Run ID") {
		t.Fatalf("runStarter() error = %v, want malformed Run ID", err)
	}
}
