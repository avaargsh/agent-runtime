"""Offline evidence-verifier regression; no Collector or network required."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


VERIFIER = Path(__file__).with_name("verify_collector_restart.py")
TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"
PARENT = "00f067aa0ba902b7"
BEFORE = "0000000000000001"
OFFLINE = "0000000000000002"
AFTER = "0000000000000003"


class CollectorRestartVerifierTest(unittest.TestCase):
    def verify(self, missing=None, span_name="after", replay=False):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "traces.jsonl"
            log = Path(tmp) / "test.log"
            phases = [("before", BEFORE), ("offline", OFFLINE), ("after", AFTER)]
            lines = [
                f"restart lab span runtime.collector.restart.{phase} trace={TRACE} span={sid}"
                for phase, sid in phases if phase != missing
            ]
            lines += ["Runtime OTLP span export failed",
                      f"restart lab recovered using same provider span={AFTER}"]
            if missing != "pass":
                lines.append("--- PASS: TestRuntimeCollectorRestartLab (1.00s)")
            log.write_text("\n".join(lines) + "\n")
            spans = [{"name": f"runtime.collector.restart.{span_name}", "traceId": TRACE,
                      "spanId": AFTER, "parentSpanId": PARENT}]
            if replay:
                spans.append({"name": "runtime.collector.restart.offline", "traceId": TRACE,
                              "spanId": OFFLINE, "parentSpanId": PARENT})
            output.write_text(json.dumps({"resourceSpans": [{"scopeSpans": [{"spans": spans}]}]}) + "\n")
            return subprocess.run([sys.executable, str(VERIFIER), str(output), str(log)],
                                  capture_output=True, text=True)

    def test_complete_evidence(self):
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_missing_required_evidence(self):
        for phase in ("before", "offline", "pass"):
            with self.subTest(phase=phase):
                self.assertNotEqual(self.verify(missing=phase).returncode, 0)

    def test_wrong_span_name(self):
        self.assertNotEqual(self.verify(span_name="offline").returncode, 0)

    def test_offline_span_replay(self):
        self.assertNotEqual(self.verify(replay=True).returncode, 0)


if __name__ == "__main__":
    unittest.main()
