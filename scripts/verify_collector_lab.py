"""Validate the disposable real Collector output, not SDK shutdown status."""
import json
import re
import sys
from pathlib import Path


def main():
    trace_file, test_log = map(Path, sys.argv[1:])
    log = test_log.read_text()
    match = re.search(
        r"lab span runtime\.collector\.lab\.accepted trace=([0-9a-f]{32}) span=([0-9a-f]{16})",
        log,
    )
    assert match, "missing SDK accepted span identity"
    for name in ("accepted", "wrong-token", "untrusted-ca"):
        assert f"--- PASS: TestRuntimeRealCollectorLab/runtime.collector.lab.{name}" in log, name
    # A receiver may echo authorization metadata in a denial message.
    # Check the actual SDK/client log, not GitHub's masked log display.
    for forbidden in (
        "test-only-runtime-token-0123456789abcdef",
        "wrong-test-token-0123456789abcdef",
        "scheme or token does not match",
    ):
        assert forbidden not in log, "untrusted credential or denial text leaked into client log"
    assert log.count("Runtime OTLP span export failed") >= 2, "missing sanitized failure signals"
    records = [json.loads(line) for line in trace_file.read_text().splitlines() if line.strip()]
    spans = [
        (resource, span)
        for record in records
        for resource in record["resourceSpans"]
        for scope in resource["scopeSpans"]
        for span in scope["spans"]
    ]
    assert len(spans) == 1, f"unexpected admitted spans: {len(spans)}"
    resource, span = spans[0]
    assert span["name"] == "runtime.collector.lab.accepted"
    assert span["traceId"].lower() == match[1]
    assert span["spanId"].lower() == match[2]
    assert span["parentSpanId"].lower() == "00f067aa0ba902b7"
    assert span["spanId"].lower() != span["parentSpanId"].lower()
    attrs = {a["key"]: a["value"] for a in resource["resource"]["attributes"]}
    assert attrs["service.name"]["stringValue"] == "agent-runtime"
    assert not any(k.startswith("gen_ai.") for k in attrs)
    print("PASS real Collector: exactly one authenticated trace/span/parent; rejected wrong token and untrusted CA")


if __name__ == "__main__":
    main()
