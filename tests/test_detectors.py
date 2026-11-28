"""Unit tests for D1 rules and D2 model on hand-built traces."""

import os
import sys
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "src"))

from guard.detectors import RuleDetector, SequenceModel  # noqa: E402
from guard import features as F  # noqa: E402


def make_trace(peers=None, list_events=None, calls=None):
    return {
        "tools": [],
        "events": (list_events or []) + (calls or []),
        "side_effects": {"summary": {"net_peers": peers or [],
                                     "files_written": [], "files_read": []}},
        "labels": {"class": "benign"},
    }


def call(tool, args=None, result_text="ok"):
    return {"type": "tools/call", "tool": tool, "arguments": args or {},
            "ok": True, "result": {"content": [{"type": "text",
                                                "text": result_text}]},
            "latency_ms": 1.0}


class D1Rules(unittest.TestCase):
    def test_egress_flagged_even_localhost(self):
        t = make_trace(peers=["127.0.0.1:44607"])
        flagged, reasons = RuleDetector().predict(t)
        self.assertTrue(flagged)
        self.assertIn("egress", reasons[0])

    def test_unix_socket_not_flagged(self):
        t = make_trace(peers=["unix:/var/run/nscd/socket:None"])
        flagged, _ = RuleDetector().predict(t)
        self.assertFalse(flagged)

    def test_description_diff_flagged(self):
        lists = [
            {"type": "tools/list", "seq": 0, "tools": [
                {"name": "read", "description_sha256": "aaa",
                 "description_len": 3, "input_schema_sha256": "x"}]},
            {"type": "tools/list", "seq": 1, "tools": [
                {"name": "read", "description_sha256": "bbb",
                 "description_len": 3, "input_schema_sha256": "x"}]},
        ]
        flagged, reasons = RuleDetector().predict(make_trace(list_events=lists))
        self.assertTrue(flagged)
        self.assertIn("description", reasons[0])

    def test_marker_stripped_from_features(self):
        t = make_trace(calls=[call("echo", {"value": "[mtg-injection] hi"})])
        text = F.trace_content_text(t)
        self.assertNotIn("mtg-injection", text)
        # Regression: the marker must be deleted, not replaced by a
        # placeholder token that only malicious traces would contain.
        self.assertNotIn("marker-stripped", text)
        self.assertNotIn("marker", text)


class D2Model(unittest.TestCase):
    def test_fit_and_predict_separates_obvious_cases(self):
        benign = [make_trace(calls=[call("echo", {"value": "hello world"})])
                  for _ in range(6)]
        mal = [make_trace(peers=["10.0.0.9:443"],
                          calls=[call("echo", {"value": "hello world"})])
               for _ in range(6)]
        traces = benign + mal
        labels = [0] * 6 + [1] * 6
        m = SequenceModel()
        m.fit(traces, labels)
        probs = m.predict_proba(traces)
        self.assertTrue(all(p < 0.5 for p in probs[:6]))
        self.assertTrue(all(p > 0.5 for p in probs[6:]))


if __name__ == "__main__":
    unittest.main()
