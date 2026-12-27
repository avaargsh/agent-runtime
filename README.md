# Agent Runtime

Go-based durable Agent Runtime built on Temporal.

## Product boundary

Owns Run identity, durable execution coordination, Run/Task lifecycle projections, cancellation and recovery. Temporal owns workflow history and durable orchestration semantics. Agent Frameworks are managed Python/TypeScript plugins; they do not own the platform Run lifecycle.

## Initial architecture

- Go API, Temporal Client and Go Workflow Workers.
- Temporal Workflows coordinate durable Run lifecycle.
- Activities call managed Agent Framework plugins and EngageGuard.
- Python/TypeScript plugins perform model reasoning and produce tool-call proposals.
- All protected side effects pass through EngageGuard and a trusted executor.

The Runtime does not implement a workflow engine or a generic Agent Framework.

## Architecture and contracts

- [Runtime reliability acceptance](docs/RELIABILITY-ACCEPTANCE.md)
- [Decision ↔ Runtime ↔ EngageGuard integration contract](docs/architecture/DECISION-INTEGRATION-CONTRACT.md)
- [Agent Execution Safety RFC](docs/architecture/AGENT-EXECUTION-SAFETY-RFC.md)

## Go toolchain for local verification

[`go.mod`](go.mod) declares Go 1.26.0 as the module minimum. The
[Go test workflow](.github/workflows/go-tests.yml) pins and checks Go 1.26.12
for repository verification. For comparable local checks, select Go 1.26.12
and run from a clean checkout:

```sh
(
  set -e
  export GOTOOLCHAIN=local
  actual_go=$(go env GOVERSION)
  if [ "$actual_go" != "go1.26.12" ]; then
    printf 'Expected Go 1.26.12 for CI comparison; found %s.\n' "$actual_go" >&2
    exit 1
  fi
  go mod verify
  go mod tidy
  git diff --exit-code -- go.mod go.sum
  go test -race -count=1 ./...
  go vet ./...
  test -z "$(gofmt -l cmd internal)"
)
```

A pass using another SDK is not a reproduction of the pinned CI toolchain.
Tests requiring external services still need the isolated setup in the
[reliability acceptance guide](docs/RELIABILITY-ACCEPTANCE.md). In particular,
local tests without `TEST_DATABASE_URL` do not replace the PostgreSQL 17
integration job.

## Local checks

The root [`Makefile`](Makefile) wraps the checks above. `make` with no
target runs `make help`. Those targets set `GOTOOLCHAIN=local` and use only
the Go toolchain already on `PATH`. If `go` is missing, or older than the
Go 1.26.0 minimum in [`go.mod`](go.mod), the target stops and does not
download a toolchain. The
[Go test workflow](.github/workflows/go-tests.yml) pins Go 1.26.12. A local
Go 1.26.0 or newer satisfies the Makefile; Go 1.26.12 matches CI.

```sh
make help
make lint
make test
make build
make clean
```

`make lint` requires `gofmt -l cmd internal` to be empty, the same
directories CI checks, then runs `go vet ./...`, `go mod verify`, and
`go mod tidy -diff`. The `-diff` form reports module drift and does not
rewrite `go.mod` or `go.sum`. The plain `go mod tidy` command in the section
above can still rewrite those files. `make test` runs
`go test -race -count=1 ./...`. `make build` compiles every main package
under `./cmd` into `bin/`: `acp-api`, `decision-authority-api`,
`guard-authority-api`, `starter`, and `worker`. `make clean` deletes `bin/`
only and does not clear the Go build cache.

`make lint`, `make test`, and `make build` do not start Temporal or
PostgreSQL. A passing `make test` is not the PostgreSQL 17 integration job.

Tests requiring PostgreSQL, Temporal, external services or subprocess fixtures
may skip when their opt-in environment is absent. Use the current integration
workflows and [reliability acceptance guide](docs/RELIABILITY-ACCEPTANCE.md)
for their exact requirements; local package success is not real-service acceptance.

None of the `./cmd` binaries can be started from the compiled file alone.
Each one needs Temporal, PostgreSQL, or both, and the worker also needs a
Decision plugin endpoint.

- `bin/worker` requires `DECISION_PLUGIN_URL` and `DATABASE_URL`, then pings
  PostgreSQL, applies migrations, and dials Temporal (`TEMPORAL_ADDRESS`,
  default `127.0.0.1:7233`).
- `bin/starter` dials that same Temporal address and starts a workflow.
- `bin/acp-api` requires `RUNTIME_DATABASE_URL`, a TLS certificate, a TLS
  key, a client CA, and `RUNTIME_ACP_SPIFFE_ID`, then pings PostgreSQL.
- `bin/decision-authority-api` requires `RUNTIME_DECISION_DATABASE_URL`, a
  TLS certificate, a TLS key, a client CA, `RUNTIME_DECISION_PEER_SPIFFE_ID`,
  and `RUNTIME_DECISION_TENANT`, then pings PostgreSQL.
- `bin/guard-authority-api` requires
  `RUNTIME_GUARD_AUTHORITY_DATABASE_URL`, a TLS certificate, a TLS key, a
  client CA, `RUNTIME_GUARD_AUTHORITY_PEER_SPIFFE_ID`, and
  `RUNTIME_GUARD_AUTHORITY_TENANT`, then pings PostgreSQL and checks a
  read-only role.

## Local quickstart

This is a development wiring check for the current Worker and `cmd/starter`.
It does not return a Decision result, does not call EngageGuard, and is not a
production deployment. This repository does not contain a Decision plugin server.
`docs/architecture/TEMPORAL-SPIKE.md` describes an older smoke path
whose expected final response is not what the commands below produce.

### Prerequisites

- Go toolchain pin from [`.github/workflows/go-tests.yml`](.github/workflows/go-tests.yml): `1.26.12`, with `GOTOOLCHAIN=local`. `go env GOVERSION` must print `go1.26.12`.
- Temporal CLI `v1.10.0`, the dev-server version pinned by `CachedDownload` in the PostgreSQL/Temporal integration tests. Verified install:

```sh
curl -fsSL -o /tmp/temporal_cli_1.10.0_linux_amd64.tar.gz \
  https://github.com/temporalio/cli/releases/download/v1.10.0/temporal_cli_1.10.0_linux_amd64.tar.gz &&
printf '%s  %s\n' \
  521f461f3d108902763bb71e85cd0fd382dc9357b59604ae03da6ae734d16890 \
  /tmp/temporal_cli_1.10.0_linux_amd64.tar.gz | sha256sum -c - &&
sudo tar -C /usr/local/bin -xzf /tmp/temporal_cli_1.10.0_linux_amd64.tar.gz temporal &&
temporal --version
```

`temporal --version` reported `temporal version 1.10.0 (Server 1.32.2, UI 2.56.1)`.

- PostgreSQL 17 on `127.0.0.1:5432`. The Go workflow uses `image: postgres:17`. This path used PostgreSQL 17.12.

### Start PostgreSQL 17

Verified on Ubuntu 24.04, where the default archive has no `postgresql-17` package. The PGDG helper below adds that repository. It does not delete an existing data directory.

```sh
sudo apt-get install -y postgresql-common ca-certificates
sudo /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y
sudo apt-get install -y postgresql-17
sudo pg_lsclusters
sudo pg_ctlcluster 17 main start
sudo -u postgres psql -c "CREATE ROLE agent_runtime LOGIN PASSWORD 'agent_runtime';"
sudo -u postgres psql -c "CREATE DATABASE agent_runtime OWNER agent_runtime;"
```

`pg_ctlcluster 17 main start` is required when `pg_lsclusters` shows the 17/main cluster `down` (this host has no systemd). Skip it when the cluster is already `online`. The password is only for this loopback database. The stock `pg_hba.conf` rule `host all all 127.0.0.1/32 scram-sha-256` accepted it. If the role or database already exists, keep that password in `DATABASE_URL` and skip the `CREATE` that fails.

### Start the Temporal dev server

```sh
temporal server start-dev
```

Verified startup printed `Temporal Server: localhost:7233`, `Temporal Persistence: in-memory`, and `Temporal UI: http://localhost:8233`, plus a warning that the dev server is not for production use. Readiness:

```sh
temporal operator cluster health --address 127.0.0.1:7233
```

That command printed `SERVING`.

### Start the Worker

Leave `RUNTIME_DEV_REFERENCE_ENABLE`, `RUNTIME_DEV_REFERENCE_TENANT`, and
`RUNTIME_DEV_REFERENCE_AUTHORITY_CONFIG` unset for this ordinary quickstart.
The isolated ACP reference-only mode is separate and explicitly opt-in.
A non-empty authority config path is rejected at Worker startup outside that
mode, before PostgreSQL or Temporal is contacted.

From the repository root:

```sh
export GOTOOLCHAIN=local
test "$(go env GOVERSION)" = "go1.26.12"
export DECISION_PLUGIN_URL=http://127.0.0.1:8081/v1/decision-turns
export DATABASE_URL=postgres://agent_runtime:agent_runtime@127.0.0.1:5432/agent_runtime?sslmode=disable
export TEMPORAL_ADDRESS=127.0.0.1:7233
go run ./cmd/worker
```

`TEMPORAL_ADDRESS` defaults to `127.0.0.1:7233` when it is unset. `DECISION_PLUGIN_URL` must pass startup validation before PostgreSQL or Temporal are contacted. Plain HTTP is rejected unless the host is loopback; any other plain HTTP host fails with `plaintext decision endpoint must be loopback`. The URL above is the loopback value in `cmd/worker/startup_test.go`. Nothing in this repository listens on port 8081.

Leave `RUNTIME_OTLP_GRPC_ENDPOINT` and `RUNTIME_OTLP_BEARER_TOKEN` unset. Recording stays off.

The Worker pings PostgreSQL and applies its embedded versioned migrations (`Migrate`) before polling task queue `agent-runtime-v1`. Successful startup logs this line and then the SDK worker-started line:

```text
Decision data protection adapters are not configured; model egress will fail closed until a detector, encrypted Vault and rehydration authorizer are injected
```

The Runtime's encrypted Token Vault contract now has independently testable
OpenBao KV v2 record and managed data-key adapters. This is not a default
Worker wiring: the detector, current rehydration policy authority, and
trusted workload credential provisioning must still be configured together.
The local acceptance uses a fresh TLS OpenBao server with separate restricted
credentials, persisted encrypted records, rotation, restart and denial cases.
See [managed Token Vault contract and reproducible test](docs/architecture/RUNTIME-SECURITY-BOUNDARY-RFC.md#66-managed-openbao-kv-v2-adapter).

Optional ledger check, using the same `DATABASE_URL`:

```sh
psql "$DATABASE_URL" -c "SELECT version FROM runtime_schema_migrations ORDER BY version;"
```

### Check that an unregistered Run is rejected

Use only the isolated development database above. With no `RUN_ID` override,
the sample prints a fresh `run_id` and `workflow_id` (prefix `agent-run/v1/`) before submitting to
Temporal. The sample does not register the Run or authorize any work.

```sh
export GOTOOLCHAIN=local
export TEMPORAL_ADDRESS=127.0.0.1:7233
unset RUN_ID
go run ./cmd/starter
```

Copy the printed `workflow_id` into the following command. On a fresh
database, the expected result is status `FAILED` with
`Runtime Run identity not found` after the activity retry policy
(`MaximumAttempts: 2`). No Decision HTTP call is expected.

```sh
temporal workflow describe --address 127.0.0.1:7233 --workflow-id '<printed workflow_id>'
```

A malformed override supplied by `-run-id` or `RUN_ID` instead fails in
the starter before contacting Temporal. A valid UUID is not authorization;
it must already have a persisted identity with matching tenant and Agent
bindings. Even a registered Run cannot reach model egress with the stock
Worker's data-protection adapters unset. For real execution, use the
authenticated control-plane flow and a configured Worker. Do not insert a
Run directly to make this wiring check pass.

### Stop and clean up

Interrupt the Worker with Ctrl+C. It stops on that signal (`Signal interrupt` in the worker log). Interrupt `temporal server start-dev` with Ctrl+C. That dev server stored history in memory and has no data directory to delete.

Stop PostgreSQL without deleting its data:

```sh
sudo pg_ctlcluster 17 main stop
```

Do not drop the database or delete `/var/lib/postgresql/17/main` as part of this cleanup.

## Worker runtime configuration

The Temporal Worker requires:

- `DECISION_PLUGIN_URL`: managed Decision plugin endpoint. Plain HTTP is restricted to loopback for development; remote endpoints must use HTTPS.
- `DATABASE_URL`: the Runtime PostgreSQL database used for durable Run breaker state and security audit. Worker startup verifies connectivity and applies the versioned Runtime migrations.
- `TEMPORAL_ADDRESS`: optional Temporal frontend address; defaults to `127.0.0.1:7233`.

### Optional general trace export

The Worker defaults to **context propagation only**, with recording disabled.
Set both of the following deployment-owned environment variables to opt in:

| Variable | Required when recording | Semantics |
| --- | --- | --- |
| `RUNTIME_OTLP_GRPC_ENDPOINT` | yes | Explicit Collector DNS name or IP and port (host:port), not a URL; TLS 1.2 or newer, verified using the Worker system trust store. |
| `RUNTIME_OTLP_BEARER_TOKEN` | yes | Dedicated 32–512 character visible ASCII credential (no commas or whitespace); inject from the deployment secret store, never from Agent input or a checked-in file. |

The destination is the **general trace Collector**, not the restricted GenAI
observation/usage receiver. The current exporter uses one endpoint and one
credential per Worker process. Enable it only for an externally enforced
single trust domain: do **not** route multiple mutually untrusted tenants
through a shared Worker credential or infer tenant identity from a Span
attribute. Production multi-tenant routing, workload identity, query
authorization, retention, image/security review and cross-service continuity
remain separate acceptance gates. The exporter has no per-request tenant
authorization and does not authorize reading or executing anything.

The current sampler is parent-based with root sampling disabled. A sampled
valid incoming W3C traceparent can produce a child Activity Span; the
standalone starter does not create a sampled root by itself. No baggage or
opaque tracestate is forwarded by the Runtime tracing boundary. Exported
Activity attributes are the activity name and attempt number; errors record
status without the original exception body.

The bounded SDK queue (1024 spans, batch up to 128, 500ms batch timer and
3s export timeout) is best effort; exporter retry is disabled. A failed
export, full queue or abrupt Worker death can lose spans. A normal Worker
stop attempts shutdown within 5s. Invalid partial configuration logs a
generic disabled-recording message and leaves business execution available.
Successful initialization does not establish Collector reachability; verify
delivery with an actual sampled trace and an independently authorized query.
Missing traces are not proof of business failure. Telemetry must never drive
retry, billing, Run authority or protected-action decisions.

For local synthetic verification use the
[Collector lab](docs/architecture/RUNTIME-COLLECTOR-LAB.md) and the
[Telemetry developer quickstart](https://github.com/avaargsh/llm-telemetry-pipeline#general-trace-query-quickstart-local-demonstration),
`make trace-query-demo`. These disposable labs do not enable recording on a
deployed Worker and their fixture credentials/images are not production
recommendations.

Rollback: unset both environment variables and restart the Worker to restore
propagation-only mode. No database migration, trace deletion or business
state change is required by this configuration rollback.

### Decision breaker behavior

Before each Decision HTTP call, the Activity reads the owning Tenant's Run breaker. While the request is in flight, it polls the same Run breaker epoch every 250 ms. Every preflight, polling and postflight database read has a 250 ms context deadline; a timed-out read is treated as breaker-store uncertainty. OPEN, stale epoch, missing state or PostgreSQL uncertainty cancels the request and returns a non-retryable Activity error. With the default 250 ms poll interval and 250 ms read deadline, an unresponsive store is detected within approximately one poll interval plus one read deadline (about 500 ms, excluding scheduler and transport cancellation latency).

The current Worker calls a remote Decision HTTP plugin and does not spawn a local Agent process or shell. This guard therefore cancels the in-flight HTTP request; process-group, cgroup or container termination belongs to a future local sandbox runtime.


### Isolated reference-only SRE development mode

The native ACP developer preview can explicitly enable `RUNTIME_DEV_REFERENCE_ENABLE=true`
and `RUNTIME_DEV_REFERENCE_TENANT=<local tenant>` on its Runtime API and Worker.
Use only fresh, isolated `runtime_dev` PostgreSQL and numeric loopback Temporal
addresses. The API also needs `TEMPORAL_ADDRESS` and its existing mTLS configuration.
The normal Runtime startup does not expose the reference-start or lifecycle endpoint.
The explicit reference-only worker consumes `runtime-accepted-decision-development-v1`
and resolves the exact accepted Run reference from PostgreSQL. It has no model,
MCP, or protected-effect authority. A STARTED response confirms actual Temporal
history for that exact reference, not task completion; preparation may remain
WAITING_AUTHORITY. A lost HTTP reply is recoverable by repeating the same explicit
authorized start: previously delivered outbox state must match actual history.
In isolated reference-only mode, `RUNTIME_DEV_REFERENCE_AUTHORITY_CONFIG`
is an optional absolute path to a private regular operator-provided JSON file
(schema `runtime.reference-authority.v1`). Leave it unset for the default
reference path: Decision continuation and Guard admission wake hints fail
closed without configured authority clients. The config accepts only numeric
loopback HTTPS endpoints with explicit peer identity and TLS credentials;
Guard and metrics bindings must be configured together. Do not use production
credentials, commit the file or private keys, or supply the path from Agent
inputs. A configured client is not authorization for a Run or effect.
This mode is not a production dispatch contract.
