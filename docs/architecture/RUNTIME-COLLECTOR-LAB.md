# General Runtime trace Collector lab

This is an opt-in isolated CI acceptance fixture using the same versioned
Collector contrib image (0.120.0) as the existing Telemetry Pipeline M11.5
lab. It is not a production image recommendation, security approval, or
trace storage product. No GenAI receiver or usage ledger is in this path.

Runtime's official OTLP/gRPC exporter sends three synthetic Activity spans
to a loopback-only Collector with a short-lived TLS certificate and test-only
bearer credential. The file exporter writes temporary OTLP JSON. After
Collector stop, an independent verifier requires exactly one admitted span:
the accepted trace/span/parent IDs and fixed Runtime resource identity must
match; wrong-token and untrusted-CA spans must not appear. The SDK returning
from Shutdown is not used as a delivery acknowledgement.

See the Runtime real Collector lab workflow for reproducible commands.
The output and TLS material are deleted by cleanup. No external network
export or production data is intended. This proves only the tested fixture,
not production HA, durable delivery, tenant routing, a queryable trace store,
or real multi-service trace continuity. Production Collector version/digest,
security review, credentials, tenancy, retention and storage/query backend
remain separately gated.

## Collector restart

A separate opt-in test holds one SDK provider and gRPC connection across
actual stop/start of the isolated Collector container. It observes a
pre-outage span in the file, confirms the listener is down, submits a
synthetic offline span, waits beyond the configured export deadline, and
restarts the same container. New synthetic probes demonstrate reconnect;
the final file must contain only post-restart IDs from the same provider.
The verifier also requires a sanitized export failure signal and excludes
the offline span. This demonstrates best-effort loss and reconnect, not
durable export, exactly-once delivery, or application recovery SLO.
