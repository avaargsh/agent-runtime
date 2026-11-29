package postgres_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-runtime/internal/startdispatch"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/worker"
	"go.temporal.io/sdk/workflow"
)

// The optional fixture exercises a real Worker and fixed synthetic model input.
// It is not an implementation of protected model/tool dispatch or a Run outcome.
func TestCodingWorkerRecordsFixedModelReceipt(t *testing.T) {
	if os.Getenv("RUNTIME_TEMPORAL_INTEGRATION") != "1" || os.Getenv("RUNTIME_CODING_MODEL_TEST") != "1" {
		t.Skip("requires explicitly provisioned local PostgreSQL, Temporal and Gateway model")
	}
	endpoint, err := url.Parse(os.Getenv("RUNTIME_CODING_MODEL_URL"))
	if err != nil || endpoint.Scheme != "http" || endpoint.Hostname() != "127.0.0.1" ||
		endpoint.User != nil || endpoint.Opaque != "" || endpoint.RawPath != "" || endpoint.RawQuery != "" ||
		endpoint.ForceQuery || strings.Contains(endpoint.String(), "#") || endpoint.Path != "/v1/chat/completions" {
		t.Fatal("only the fixed loopback chat-completions endpoint is allowed")
	}
	port, err := strconv.Atoi(endpoint.Port())
	if err != nil || port < 1 || port > 65535 {
		t.Fatal("invalid loopback port")
	}
	pool, store := newTestStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	cmd := testIntent()
	cmd.Input = []byte(disposableCodingIssueFixture)
	receipt, err := store.AcceptIntentWithPrincipal(ctx, cmd, trustedSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	// Test-only relation in the isolated schema, not a Runtime migration.
	if _, err := pool.Exec(ctx, `CREATE TABLE fixture_worker_model_receipts (
		run_id uuid PRIMARY KEY, execution_id uuid NOT NULL,
		output_sha256 text NOT NULL, output_tokens integer NOT NULL CHECK (output_tokens > 0))`); err != nil {
		t.Fatal(err)
	}

	server, err := testsuite.StartDevServer(ctx, testsuite.DevServerOptions{
		CachedDownload: testsuite.CachedDownload{Version: "v1.10.0"},
		ExistingPath:   os.Getenv("RUNTIME_ISSUE_TEMPORAL_CLI"),
		DBFilename:     filepath.Join(t.TempDir(), "history.db"), LogLevel: "error",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	c := server.Client()
	defer c.Close()

	verified := make(chan startdispatch.Result, 1)
	w := worker.New(c, startdispatch.DevelopmentQueue, worker.Options{})
	w.RegisterWorkflowWithOptions(startdispatch.AdmissionProbe, workflow.RegisterOptions{Name: startdispatch.DevelopmentWorkflow})
	w.RegisterActivityWithOptions(func(ctx context.Context, input startdispatch.ProbeInput) (startdispatch.ProbeResult, error) {
		checkpoint, err := prepareCheckpointProbe(ctx, store, input)
		if err != nil {
			return checkpoint, err
		}
		var bound startdispatch.Result
		select {
		case bound = <-verified:
		case <-ctx.Done():
			return checkpoint, ctx.Err()
		}
		if !bound.Delivered || checkpoint.RunID != bound.RunID || checkpoint.ExecutionID != bound.ExecutionID {
			return checkpoint, errors.New("fixed model fixture did not receive the verified start binding")
		}
		digest, tokens, err := callFixedLocalModel(ctx, endpoint.String())
		if err != nil {
			return checkpoint, err
		}
		_, err = pool.Exec(ctx, `INSERT INTO fixture_worker_model_receipts
			(run_id,execution_id,output_sha256,output_tokens) VALUES ($1::uuid,$2::uuid,$3,$4)`,
			checkpoint.RunID, checkpoint.ExecutionID, digest, tokens)
		return checkpoint, err
	}, activity.RegisterOptions{Name: "BindAdmissionProbe"})
	if err := w.Start(); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()

	bound, err := startdispatch.DispatchOnce(ctx, store, c, "coding-model-probe", time.Minute, time.Millisecond)
	if err != nil || !bound.Delivered || bound.RunID != receipt.RunID || bound.ExecutionID == "" {
		t.Fatalf("start was not verified: %+v (%v)", bound, err)
	}
	verified <- bound
	var completed startdispatch.ProbeResult
	if err := c.GetWorkflow(ctx, receipt.WorkflowID, bound.ExecutionID).Get(ctx, &completed); err != nil {
		t.Fatal(err)
	}
	if completed.RunID != receipt.RunID || completed.ExecutionID != bound.ExecutionID ||
		completed.AttemptID == "" || completed.TurnID == "" {
		t.Fatalf("fixture completion binding changed: %+v", completed)
	}
	var hash, state string
	var tokens, count, effects int
	err = pool.QueryRow(ctx, `
		SELECT f.output_sha256,f.output_tokens,r.status,
		  (SELECT count(*) FROM fixture_worker_model_receipts),
		  (SELECT count(*) FROM runtime_execution_outbox)
		FROM fixture_worker_model_receipts f JOIN runs r ON r.run_id=f.run_id
		JOIN runtime_coding_checkpoints cp ON cp.run_id=f.run_id AND cp.execution_id=f.execution_id
		WHERE f.run_id=$1::uuid AND f.execution_id=$2::uuid
		  AND cp.attempt_id=$3::uuid AND cp.turn_id=$4::uuid`,
		completed.RunID, completed.ExecutionID, completed.AttemptID, completed.TurnID).Scan(&hash, &tokens, &state, &count, &effects)
	if err != nil || len(hash) != 64 || tokens <= 0 || state != "QUEUED" || count != 1 || effects != 0 {
		t.Fatalf("unexpected model receipt or side-effect state: hash=%q tokens=%d state=%s count=%d effects=%d (%v)",
			hash, tokens, state, count, effects, err)
	}
	t.Logf("Real Worker produced one durable fixture model receipt (%d generated tokens); business Run remains QUEUED.", tokens)
}

func callFixedLocalModel(ctx context.Context, endpoint string) (string, int, error) {
	const payload = `{"model":"local-smollm2","messages":[{"role":"user","content":"Write a short greeting."}],"max_tokens":24,"temperature":0}`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(payload))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || resp.StatusCode != http.StatusOK || len(raw) > 65536 {
		return "", 0, errors.New("fixed model fixture did not receive a bounded successful response")
	}
	var out struct {
		Model   string `json:"model"`
		Choices []struct {
			Message struct {
				Content   string            `json:"content"`
				ToolCalls []json.RawMessage `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if json.Unmarshal(raw, &out) != nil || out.Model != "local-smollm2" || len(out.Choices) != 1 ||
		len(out.Choices[0].Message.ToolCalls) != 0 || strings.TrimSpace(out.Choices[0].Message.Content) == "" ||
		out.Usage.CompletionTokens <= 0 || out.Usage.CompletionTokens > 24 {
		return "", 0, errors.New("fixed model fixture received invalid generated content or usage")
	}
	digest := sha256.Sum256([]byte(out.Choices[0].Message.Content))
	return hex.EncodeToString(digest[:]), out.Usage.CompletionTokens, nil
}
