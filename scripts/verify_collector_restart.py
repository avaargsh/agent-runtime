"""Validate post-restart trace identities against the actual Collector file."""
import json
import re
import sys
from pathlib import Path

output, log_path = map(Path, sys.argv[1:])
log = log_path.read_text()
assert "Runtime OTLP span export failed" in log, "no observed offline export failure"
assert "scheme or token does not match" not in log
assert "test-only-runtime-token-0123456789abcdef" not in log
ids = {}
for phase, trace_id, span_id in re.findall(
    r"restart lab span runtime\.collector\.restart\.(before|offline|after) trace=([0-9a-f]{32}) span=([0-9a-f]{16})",
    log,
):
    assert trace_id == "4bf92f3577b34da6a3ce929d0e0e4736"
    assert span_id not in ids
    ids[span_id] = phase
recovered = re.search(r"restart lab recovered using same provider span=([0-9a-f]{16})", log)
assert recovered, "missing same-provider recovery marker"
spans = [
    span
    for line in output.read_text().splitlines() if line.strip()
    for resource in json.loads(line)["resourceSpans"]
    for scope in resource["scopeSpans"]
    for span in scope["spans"]
]
assert spans, "no real Collector output after restart"
seen = set()
for span in spans:
    sid = span["spanId"].lower()
    assert ids.get(sid) == "after", "unexpected replay or unknown span"
    assert sid not in seen, "duplicate span"
    seen.add(sid)
    assert span["traceId"].lower() == "4bf92f3577b34da6a3ce929d0e0e4736"
    assert span["parentSpanId"].lower() == "00f067aa0ba902b7"
assert recovered[1] in seen
print(f"PASS same-provider restart: {len(seen)} new spans, offline span absent, failure signal retained")
