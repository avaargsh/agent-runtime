# Finance start Outbox routing

Migration 17 separates the start event for an ACP Run with the immutable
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

### Competing development lineages

The draft Coding checkpoint stack (#113) also uses migration 17 for a
different SQL change. Do not compose the two draft branches or reuse a
database migrated by the other branch. Startup checks the actual finance
catalog even when version 17 exists in the ledger and rejects the wrong
lineage without rewriting it or queued starts. Choose the merge order,
then assign the later stack unused versions and rerun both clean-install
and isolated upgrade checks. Do not renumber a migration already used in
an authorized environment.

## Consumers

Use `ClaimFinanceRuntimeStart`, `ReleaseFinanceRuntimeStart`, and
`AcknowledgeFinanceRuntimeStart` together. The existing methods continue
to service the legacy queue. ACK and release validate the correct event
type, lease owner, attempt counter and expiration. No finance dispatcher,
Worker, or independent authorization is registered by this migration.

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
