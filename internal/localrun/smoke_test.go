package localrun

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	decisionURL = "DECISION_PLUGIN_URL=http://127.0.0.1:8081/api/v1/decision-turns"
	databaseURL = "DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/agent_runtime_test?sslmode=disable"
	makeTarget  = "make: *** No rule to make target 'trace-query-demo'.  Stop."
	needDB      = "DATABASE_URL is required for Run breaker enforcement"
	needPlugin  = "DECISION_PLUGIN_URL is required"
	pgRefused   = "dial tcp 127.0.0.1:5432: connect: connection refused"
	dialRefused = `failed reaching server: connection error: desc = "transport: Error while dialing: dial tcp 127.0.0.1:7233: connect: connection refused"`
)

// TestDocumentedLocalRun builds the worker and starter and runs the commands
// in README.md and docs/architecture/TEMPORAL-SPIKE.md. Assertions match the
// outputs recorded there. A subtest is skipped when 127.0.0.1:5432 or
// 127.0.0.1:7233 is already accepting connections, or when the temporal CLI
// is installed, because those states replace the documented failure output.
// The commands do not need Docker.
func TestDocumentedLocalRun(t *testing.T) {
	root := moduleRoot(t)
	readme := mustRead(t, filepath.Join(root, "README.md"))
	spike := mustRead(t, filepath.Join(root, "docs", "architecture", "TEMPORAL-SPIKE.md"))
	if !bytes.Contains(readme, []byte(makeTarget)) {
		t.Fatalf("README.md no longer documents %q", makeTarget)
	}
	for _, phrase := range []string{needDB, needPlugin, pgRefused, dialRefused, "Accepted: hello", "temporal: command not found", "No module named 'decision_plugin'"} {
		if !bytes.Contains(spike, []byte(phrase)) {
			t.Fatalf("TEMPORAL-SPIKE.md no longer documents %q", phrase)
		}
	}

	t.Run("make trace-query-demo", func(t *testing.T) {
		got := runCmd(t, root, os.Environ(), "make", "trace-query-demo")
		if got.code != 2 {
			t.Fatalf("exit = %d, want 2\nstderr:\n%s", got.code, got.stderr)
		}
		if strings.TrimSpace(got.stderr) != makeTarget || got.stdout != "" {
			t.Fatalf("stdout=%q stderr=%q", got.stdout, got.stderr)
		}
	})

	bin := t.TempDir()
	worker := filepath.Join(bin, "worker")
	starter := filepath.Join(bin, "starter")
	build := runCmd(t, root, os.Environ(), "go", "build", "-o", worker, "./cmd/worker")
	if build.code != 0 {
		t.Fatalf("build worker exit %d\n%s%s", build.code, build.stdout, build.stderr)
	}
	build = runCmd(t, root, os.Environ(), "go", "build", "-o", starter, "./cmd/starter")
	if build.code != 0 {
		t.Fatalf("build starter exit %d\n%s%s", build.code, build.stdout, build.stderr)
	}

	t.Run("worker binary requires plugin url", func(t *testing.T) {
		got := runCmd(t, root, isolatedEnv(), worker)
		assertExitLine(t, got, 1, needPlugin, false)
	})
	t.Run("worker binary requires database", func(t *testing.T) {
		got := runCmd(t, root, isolatedEnv(decisionURL), worker)
		assertExitLine(t, got, 1, needDB, false)
	})
	t.Run("go run worker requires database", func(t *testing.T) {
		got := runCmd(t, root, envWithout(decisionURL), "go", "run", "./cmd/worker")
		assertExitLine(t, got, 1, needDB, true)
	})
	t.Run("worker postgres connection refused", func(t *testing.T) {
		if tcpOpen(t, "127.0.0.1:5432") {
			t.Skip("PostgreSQL is accepting connections on 127.0.0.1:5432; not starting the worker against a live database")
		}
		got := runCmd(t, root, isolatedEnv(decisionURL, databaseURL), worker)
		assertExitLine(t, got, 1, "ping Runtime PostgreSQL:", false)
		if !strings.Contains(got.stderr, pgRefused) {
			t.Fatalf("stderr = %q, want substring %q", got.stderr, pgRefused)
		}
	})
	t.Run("starter binary temporal refused", func(t *testing.T) {
		if tcpOpen(t, "127.0.0.1:7233") {
			t.Skip("Temporal is accepting connections on 127.0.0.1:7233; documented connection-refused output was not exercised")
		}
		got := runCmd(t, root, isolatedEnv(), starter)
		assertExitLine(t, got, 1, dialRefused, false)
		if strings.Contains(got.stdout, "Accepted: hello") || strings.Contains(got.stderr, "Accepted: hello") {
			t.Fatalf("starter printed historical plugin text:\n%s%s", got.stdout, got.stderr)
		}
	})
	t.Run("go run starter temporal refused", func(t *testing.T) {
		if tcpOpen(t, "127.0.0.1:7233") {
			t.Skip("Temporal is accepting connections on 127.0.0.1:7233; documented connection-refused output was not exercised")
		}
		got := runCmd(t, root, envWithout(), "go", "run", "./cmd/starter")
		assertExitLine(t, got, 1, dialRefused, true)
		if strings.Contains(got.stdout, "Accepted: hello") || strings.Contains(got.stderr, "Accepted: hello") {
			t.Fatalf("starter printed historical plugin text:\n%s%s", got.stdout, got.stderr)
		}
	})
	t.Run("temporal cli", func(t *testing.T) {
		if path, err := exec.LookPath("temporal"); err == nil {
			t.Skip("temporal CLI is installed at " + path + "; command-not-found output was not exercised and the dev server was not started")
		}
		got := runCmd(t, root, os.Environ(), "bash", "-c", "temporal server start-dev")
		if got.code != 127 || !strings.Contains(got.stderr, "temporal: command not found") {
			t.Fatalf("exit=%d stderr=%q", got.code, got.stderr)
		}
	})
	t.Run("python decision plugin", func(t *testing.T) {
		got := runCmd(t, root, os.Environ(), "python3", "-m", "decision_plugin.server")
		if got.code != 1 || !strings.Contains(got.stderr, "No module named 'decision_plugin'") {
			t.Fatalf("exit=%d stderr=%q", got.code, got.stderr)
		}
	})
}

func assertExitLine(t *testing.T, got cmdResult, code int, line string, goRun bool) {
	t.Helper()
	if got.code != code || got.stdout != "" || !strings.Contains(got.stderr, line) {
		t.Fatalf("exit=%d stdout=%q stderr=%q, want exit %d and %q", got.code, got.stdout, got.stderr, code, line)
	}
	hasWrapper := strings.Contains(got.stderr, "exit status 1")
	if goRun != hasWrapper {
		t.Fatalf("go run wrapper line present=%t, want %t\nstderr:\n%s", hasWrapper, goRun, got.stderr)
	}
}

type cmdResult struct {
	stdout string
	stderr string
	code   int
}

func runCmd(t *testing.T, dir string, env []string, name string, args ...string) cmdResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	if env != nil {
		cmd.Env = env
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("%s %v timed out: %v\n%s%s", name, args, err, stdout.String(), stderr.String())
	}
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("%s %v: %v\n%s%s", name, args, err, stdout.String(), stderr.String())
		}
		code = exitErr.ExitCode()
	}
	return cmdResult{stdout: stdout.String(), stderr: stderr.String(), code: code}
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}").Output()
	if err != nil {
		t.Fatalf("go list -m: %v", err)
	}
	return strings.TrimSpace(string(out))
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func isolatedEnv(extra ...string) []string {
	env := []string{}
	if path, ok := os.LookupEnv("PATH"); ok {
		env = append(env, "PATH="+path)
	}
	return append(env, extra...)
}

func envWithout(extra ...string) []string {
	drop := map[string]struct{}{
		"DATABASE_URL": {}, "TEMPORAL_ADDRESS": {}, "DECISION_PLUGIN_URL": {},
	}
	var env []string
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if _, ok := drop[key]; ok {
			continue
		}
		env = append(env, entry)
	}
	return append(env, extra...)
}

func tcpOpen(t *testing.T, addr string) bool {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
