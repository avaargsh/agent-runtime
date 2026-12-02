# Go Temporal / Python Decision Spike

Go 1.26 and Temporal Go SDK v1.50.0 are pinned in `go.mod`. The commands below are the local smoke steps. On a checkout without the Temporal CLI, PostgreSQL, or the Python Decision plugin, they exit before any workflow result. This is not a production API, authenticated plugin transport, privileged tool, model, approval, or durable invocation ledger.

1. `temporal server start-dev` is not provided by this repository. When `temporal` is not on `PATH`, `bash -c 'temporal server start-dev'` exits 127 and its stderr contains `temporal: command not found` (observed as `bash: line 1: temporal: command not found`). The dev server stays in the foreground when the CLI is installed. That process was not started in the recorded run. The process test asserts the command-not-found result only when the executable is absent, so it does not leave a dev server running.

2. `python3 -m decision_plugin.server` is not in this module. It was previously run from the agent-decision branch `feature/temporal-plugin-spike`. On this checkout the command exits 1 and stderr contains `No module named 'decision_plugin'` (observed: `/usr/bin/python3: Error while finding module specification for 'decision_plugin.server' (ModuleNotFoundError: No module named 'decision_plugin')`).

3. `go mod tidy && go test ./...` is the module check in the README local verification block. It needs the Go version selected there and a populated module cache.

4. The worker does not stay in the foreground. With only the Decision URL set, it exits 1 before it dials Temporal, so the starter in the next step does not need a second terminal.

```sh
DECISION_PLUGIN_URL=http://127.0.0.1:8081/api/v1/decision-turns go run ./cmd/worker
```

`go run` writes this to stderr and exits 1. The date and time prefix changes:

```text
DATABASE_URL is required for Run breaker enforcement
exit status 1
```

`exit status 1` is printed by `go run`, not by the worker. The same program built and started directly logs only the database line:

```sh
go build -o bin/worker ./cmd/worker
DECISION_PLUGIN_URL=http://127.0.0.1:8081/api/v1/decision-turns ./bin/worker
```

```text
DATABASE_URL is required for Run breaker enforcement
```

`bin/worker` is a local build product. This repository does not ignore `bin/`; delete it when you are done, or build outside the checkout. With neither variable set, that binary logs `DECISION_PLUGIN_URL is required` and exits 1.

With a database URL and nothing listening on `127.0.0.1:5432`, the built worker exits 1. Stderr contains `ping Runtime PostgreSQL:` and `dial tcp 127.0.0.1:5432: connect: connection refused`:

```sh
DECISION_PLUGIN_URL=http://127.0.0.1:8081/api/v1/decision-turns \
  DATABASE_URL='postgres://postgres:postgres@127.0.0.1:5432/agent_runtime_test?sslmode=disable' \
  ./bin/worker
```

Do not point `DATABASE_URL` at a database you care about: after a successful ping the worker applies migrations. The process test skips this assertion when `127.0.0.1:5432` is already accepting connections.

5. The starter has no flags. `-h` is ignored and the process still dials Temporal. `TEMPORAL_ADDRESS` defaults to `127.0.0.1:7233`.

```sh
go run ./cmd/starter
```

When nothing is listening on that address, `go run` exits 1, stdout is empty, and stderr contains:

```text
failed reaching server: connection error: desc = "transport: Error while dialing: dial tcp 127.0.0.1:7233: connect: connection refused"
exit status 1
```

The built binary logs the same dial failure and does not print the `exit status 1` line:

```sh
go build -o bin/starter ./cmd/starter
./bin/starter
```

It does not print `Accepted: hello`. That text was the historical Python plugin response. This checkout did not run the starter against a live Temporal frontend, so a successful workflow line is not recorded. The process test skips the dial assertion when `127.0.0.1:7233` is already accepting connections.

The canonical Workflow ID mapping is centralized in `internal/workflows/identity.go`:

```text
workflow_id = "agent-run/v1/" + run_id
```

Runtime creates `run_id` once per accepted `run_intent_id`; duplicate delivery/start must return the same Run and Workflow ID. The starter is a demonstration, not the idempotent production StartRun API.

This note's minimal `Turn` / `Result` DTO is a smoke-test subset, not full Agent Decision Protocol v0.1 conformance. The canonical full request/response schemas live in [agent-control-panel contracts](https://github.com/avaargsh/agent-control-panel/tree/feature/platform-foundation/contracts/agent-decision/v0.1). Before production integration, replace this subset with generated/validated DTOs and shared conformance vectors.

Workflow contains only deterministic orchestration; all HTTP I/O occurs in an Activity. The Python endpoint is loopback-only and intentionally unauthenticated, and must not be exposed outside a developer machine.

**Verification limitation:** a green unit-test workflow does not prove real Temporal Server replay, Worker restart, PostgreSQL idempotency, authenticated transport, or protected action recovery.
