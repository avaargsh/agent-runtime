# Finance start Outbox routing

Migration 23 separates the start event for an ACP Run with the immutable
input schema `data-agent.finance-query.v1`. Its event type is
`RUN_START_REQUESTED_FINANCE_V1`; existing consumers still claim only
`RUN_START_REQUESTED`. The trigger also classifies inserts from old Runtime
writers. This is routing, not acceptance of a finance query or permission
to start a production Worker.

## Upgrade

Run the Runtime migration before enabling a finance consumer. Its Outbox
table lock serializes the upgrade with start writes. Only a pending,
never-claimed finance event can be reclassified. A pending finance event
with a claim history blocks the migration: use the original Temporal
history to resolve it separately. Do not clear the attempt counter,
rewrite its profile, or assume no effect. Delivered events are kept as
historical evidence. Migration startup checks the enabled trigger and
its function definition; database administration remains a trusted boundary.

### Integration candidate

This candidate preserves Coding migrations 17–22 and appends Finance at
23. It is for clean installs and upgrades from the unchanged Coding
lineage, not for databases that installed Finance as draft version 17.
Do not rewrite an existing migration ledger to combine lineages.

## Consumers

Use `ClaimFinanceRuntimeStart`, `ReleaseFinanceRuntimeStart`, and
`AcknowledgeFinanceRuntimeStart` together. The existing methods continue
to service the legacy queue. ACK and release validate the correct event
type, lease owner, attempt counter and expiration, plus the original
RunIntent ID, request digest and Workflow ID against the persisted Run
and Outbox payload. Mismatches leave the existing lease unchanged. No
finance dispatcher, Worker, or independent authorization is registered by
this migration.

To exercise the isolation and upgrade invariants, set `TEST_DATABASE_URL`
to a disposable PostgreSQL database and run
`go test -race ./internal/store/postgres -run '^TestRuntimeStart'`.
The tests create and clean up their own schema.

The opt-in `startdispatch.DispatchFinanceOnce` connects the finance claim
to a caller-supplied, namespace-scoped history verifier. It uses the start
method only on the first lease and the inspect-only method on recovery.
It persists the Runtime Attempt and Turn before acknowledging the Outbox
lease. An acknowledgement failure after identity persistence leaves the
original lease to expire. The function still does not signal or execute
the finance Activity.

### Disposable real-history validation

`NewDisposableFinanceStart` implements the verifier using the SDK client's
actual Describe and first history event. It pins the validation-only
workflow type, queue, original execution ID and exact serialized lease
input. The caller must provision a disposable namespace and its client;
the adapter does not attest that configuration. No Worker is registered
for this validation queue and no finance Activity is scheduled. Never
route production events into it. A lost Start acknowledgement is recovered
by inspecting the original server history; missing or unrelated history
does not trigger a second Start. Hosted Temporal CI requires the five
named validation cases with real disposable PostgreSQL and Temporal.
