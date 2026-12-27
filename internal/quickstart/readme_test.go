package quickstart_test

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// TestReadmeLocalQuickstartMatchesCode fails when the README local quickstart
// names a command, env var, flag, or terminal error the Worker and starter
// no longer implement. It reads the checkout only.
func TestReadmeLocalQuickstartMatchesCode(t *testing.T) {
	root := repoRoot(t)
	readme := mustRead(t, filepath.Join(root, "README.md"))
	section := sectionAfter(t, readme, "## Local quickstart")
	workerMain := mustRead(t, filepath.Join(root, "cmd/worker/main.go"))
	starterMain := mustRead(t, filepath.Join(root, "cmd/starter/main.go"))
	startupTest := mustRead(t, filepath.Join(root, "cmd/worker/startup_test.go"))
	clientSrc := mustRead(t, filepath.Join(root, "internal/decision/client.go"))
	identitySrc := mustRead(t, filepath.Join(root, "internal/store/postgres/run_identity.go"))
	runIdentitySrc := mustRead(t, filepath.Join(root, "internal/run/identity.go"))
	workflowSrc := mustRead(t, filepath.Join(root, "internal/workflows/run.go"))
	workflowIDSrc := mustRead(t, filepath.Join(root, "internal/workflows/identity.go"))
	ci := mustRead(t, filepath.Join(root, ".github/workflows/go-tests.yml"))
	spike := mustRead(t, filepath.Join(root, "docs/architecture/TEMPORAL-SPIKE.md"))

	prose := strings.Join(strings.Fields(section), " ")
	if strings.Contains(prose, "Accepted: hello") {
		t.Fatal("local quickstart claims the historical spike result")
	}
	for _, phrase := range []string{
		"does not contain a Decision plugin server",
		"versioned migrations",
		"status `FAILED`",
		"Do not drop the database",
		"sudo pg_ctlcluster 17 main stop",
		"temporal server start-dev",
		"temporal --version",
		"sha256sum -c -",
		"temporal workflow describe --address 127.0.0.1:7233 --workflow-id '<printed workflow_id>'",
	} {
		if !strings.Contains(prose, phrase) {
			t.Fatalf("local quickstart missing %q", phrase)
		}
	}
	for _, forbidden := range []string{"DROP DATABASE", "docker volume rm", "rm -rf /var/lib/postgresql"} {
		if strings.Contains(prose, forbidden) {
			t.Fatalf("local quickstart default cleanup contains %q", forbidden)
		}
	}

	sources := map[string]string{
		"DECISION_PLUGIN_URL": workerMain,
		"DATABASE_URL":        workerMain,
		"TEMPORAL_ADDRESS":    workerMain,
		"127.0.0.1:7233":      workerMain,
		"Decision data protection adapters are not configured": workerMain,
		"RUNTIME_OTLP_GRPC_ENDPOINT":                           workerMain,
		"RUNTIME_OTLP_BEARER_TOKEN":                            workerMain,
		"workflow_id":                                          starterMain,
		"RUN_ID":                                               starterMain,
		"-run-id":                                              starterMain,
		"http://127.0.0.1:8081/v1/decision-turns":              startupTest,
		"plaintext decision endpoint must be loopback":         clientSrc,
		"Runtime Run identity not found":                       runIdentitySrc,
		"MaximumAttempts: 2":                                   workflowSrc,
		"agent-runtime-v1":                                     workflowSrc,
		"agent-run/v1/":                                        workflowIDSrc,
		"Migrate":                                              workerMain,
	}
	for phrase, source := range sources {
		if !strings.Contains(prose, phrase) {
			t.Fatalf("local quickstart missing %q", phrase)
		}
		if !strings.Contains(source, phrase) {
			t.Fatalf("source no longer contains quickstart phrase %q", phrase)
		}
	}
	if !strings.Contains(identitySrc, "run.ErrRunNotFound") || !strings.Contains(starterMain, "uuid.NewString()") {
		t.Fatal("quickstart requires a generated UUID and a persisted identity check")
	}
	if !strings.Contains(workerMain, "store.Migrate(") {
		t.Fatal("worker no longer applies migrations during startup")
	}

	getenv := regexp.MustCompile(`os\.Getenv\("([A-Z0-9_]+)"\)`)
	for _, src := range []string{workerMain, starterMain} {
		for _, match := range getenv.FindAllStringSubmatch(src, -1) {
			if !strings.Contains(prose, match[1]) {
				t.Fatalf("local quickstart omits env var %s read by cmd/worker or cmd/starter", match[1])
			}
		}
	}

	targets := goRunTargets(t, section, workerMain+"\n"+starterMain)
	if len(targets) != 2 || targets[0] != "./cmd/worker" || targets[1] != "./cmd/starter" {
		t.Fatalf("go run targets = %#v, want ./cmd/worker and ./cmd/starter", targets)
	}
	for _, target := range targets {
		mainGo := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(target, "./")), "main.go")
		src := mustRead(t, mainGo)
		if !strings.HasPrefix(src, "package main\n") || !strings.Contains(src, "func main(") {
			t.Fatalf("%s is not a command", target)
		}
	}

	goVersion := firstSubmatch(t, ci, `go-version: '([^']+)'`, "CI Go version")
	if !strings.Contains(prose, goVersion) {
		t.Fatalf("local quickstart missing CI Go version %s", goVersion)
	}
	postgresMajor := firstSubmatch(t, ci, `image: postgres:(\d+)`, "CI PostgreSQL image")
	if !strings.Contains(prose, "PostgreSQL "+postgresMajor) {
		t.Fatalf("local quickstart missing PostgreSQL %s", postgresMajor)
	}
	temporalVersion := pinnedTemporalDevServer(t, root)
	if !strings.Contains(prose, temporalVersion) {
		t.Fatalf("local quickstart missing pinned Temporal dev server %s", temporalVersion)
	}

	if !strings.Contains(spike, "Local quickstart") || !strings.Contains(spike, "Historical") {
		t.Fatal("TEMPORAL-SPIKE.md no longer points readers at the local quickstart")
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate quickstart test file")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("go.mod not found from %s: %v", file, err)
	}
	return root
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func sectionAfter(t *testing.T, doc, heading string) string {
	t.Helper()
	marker := heading + "\n"
	i := strings.Index(doc, marker)
	if i < 0 {
		t.Fatalf("missing heading %s", heading)
	}
	rest := doc[i+len(marker):]
	if j := strings.Index(rest, "\n## "); j >= 0 {
		return rest[:j]
	}
	return rest
}

func goRunTargets(t *testing.T, section, commandSource string) []string {
	t.Helper()
	blocks := fencedBlocks(t, section, "sh")
	if len(blocks) == 0 {
		t.Fatal("local quickstart has no shell commands")
	}
	getenv := map[string]bool{}
	for _, match := range regexp.MustCompile(`os\.Getenv\("([A-Z0-9_]+)"\)`).FindAllStringSubmatch(commandSource, -1) {
		getenv[match[1]] = true
	}
	allowExport := map[string]bool{"GOTOOLCHAIN": true, "PATH": true, "PGPASSWORD": true}
	var targets []string
	for _, block := range blocks {
		for _, line := range strings.Split(block, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasSuffix(line, `\`) {
				continue
			}
			if strings.HasPrefix(line, "export ") {
				for _, field := range strings.Fields(strings.TrimPrefix(line, "export ")) {
					name, _, ok := strings.Cut(field, "=")
					if !ok || name == "" {
						t.Fatalf("export without assignment: %s", line)
					}
					if allowExport[name] {
						continue
					}
					if !getenv[name] {
						t.Fatalf("quickstart exports %s, which cmd/worker and cmd/starter do not read", name)
					}
				}
				continue
			}
			if !strings.Contains(line, "go run ") {
				continue
			}
			fields := strings.Fields(line)
			for i, field := range fields {
				if field != "run" || i == 0 || fields[i-1] != "go" || i+1 >= len(fields) {
					continue
				}
				target := fields[i+1]
				if !strings.HasPrefix(target, "./") {
					t.Fatalf("go run target must be a repo-relative path: %s", line)
				}
				if i+2 < len(fields) {
					t.Fatalf("go run does not accept extra arguments in the quickstart: %s", line)
				}
				targets = append(targets, target)
			}
		}
	}
	return targets
}

func fencedBlocks(t *testing.T, section, lang string) []string {
	t.Helper()
	var blocks []string
	rest := section
	open := "```" + lang + "\n"
	for {
		i := strings.Index(rest, open)
		if i < 0 {
			break
		}
		rest = rest[i+len(open):]
		j := strings.Index(rest, "\n```")
		if j < 0 {
			t.Fatalf("unclosed %s fence in local quickstart", lang)
		}
		blocks = append(blocks, rest[:j])
		rest = rest[j+len("\n```"):]
	}
	return blocks
}

func firstSubmatch(t *testing.T, text, pattern, label string) string {
	t.Helper()
	match := regexp.MustCompile(pattern).FindStringSubmatch(text)
	if match == nil {
		t.Fatalf("missing %s", label)
	}
	return match[1]
}

func pinnedTemporalDevServer(t *testing.T, root string) string {
	t.Helper()
	re := regexp.MustCompile(`CachedDownload\{Version: "([^"]+)"\}`)
	var version string
	err := filepath.WalkDir(filepath.Join(root, "internal"), func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, match := range re.FindAllSubmatch(body, -1) {
			found := string(match[1])
			if version == "" {
				version = found
				continue
			}
			if found != version {
				t.Fatalf("Temporal dev server pin %s disagrees with %s in %s", version, found, path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if version == "" {
		t.Fatal("no pinned Temporal dev server version")
	}
	return version
}
