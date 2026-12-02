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
[Go test workflow](.github/workflows/go-tests.yml) pins and checks Go 1.26.11
for repository verification. For comparable local checks, select Go 1.26.11
and run from a clean checkout:

```sh
export GOTOOLCHAIN=local
test "$(go env GOVERSION)" = "go1.26.11"
go mod verify
go mod tidy
git diff --exit-code -- go.mod go.sum
go test -race -count=1 ./...
go vet ./...
test -z "$(gofmt -l cmd internal)"
```

A pass using another SDK is not a reproduction of the pinned CI toolchain.
Tests requiring external services still need the isolated setup in the
[reliability acceptance guide](docs/RELIABILITY-ACCEPTANCE.md). In particular,
local tests without `TEST_DATABASE_URL` do not replace the PostgreSQL 17
integration job.

## Worker runtime configuration

The Temporal Worker requires:

- `DECISION_PLUGIN_URL`: managed Decision plugin endpoint. Plain HTTP is restricted to loopback for development; remote endpoints must use HTTPS.
- `DATABASE_URL`: the Runtime PostgreSQL database used for durable Run breaker state and security audit. Worker startup verifies connectivity and applies the versioned Runtime migrations.
- `TEMPORAL_ADDRESS`: optional Temporal frontend address; defaults to `127.0.0.1:7233`.

Commands that build and start `worker` and `starter`, and the output they produce without Temporal or PostgreSQL, are in [the Temporal spike note](docs/architecture/TEMPORAL-SPIKE.md).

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
[Telemetry developer quickstart](https://github.com/avaargsh/llm-telemetry-pipeline#general-trace-query-quickstart-local-demonstration).
`make trace-query-demo` belongs to that telemetry checkout. This repository
has no such target: `make trace-query-demo` here exits 2 and prints
`make: *** No rule to make target 'trace-query-demo'.  Stop.`
These disposable labs do not enable recording on a
deployed Worker and their fixture credentials/images are not production
recommendations.

Rollback: unset both environment variables and restart the Worker to restore
propagation-only mode. No database migration, trace deletion or business
state change is required by this configuration rollback.

### Decision breaker behavior

Before each Decision HTTP call, the Activity reads the owning Tenant's Run breaker. While the request is in flight, it polls the same Run breaker epoch every 250 ms. Every preflight, polling and postflight database read has a 250 ms context deadline; a timed-out read is treated as breaker-store uncertainty. OPEN, stale epoch, missing state or PostgreSQL uncertainty cancels the request and returns a non-retryable Activity error. With the default 250 ms poll interval and 250 ms read deadline, an unresponsive store is detected within approximately one poll interval plus one read deadline (about 500 ms, excluding scheduler and transport cancellation latency).

The current Worker calls a remote Decision HTTP plugin and does not spawn a local Agent process or shell. This guard therefore cancels the in-flight HTTP request; process-group, cgroup or container termination belongs to a future local sandbox runtime.

