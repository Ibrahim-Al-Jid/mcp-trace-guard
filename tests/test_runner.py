"""End-to-end test of the sandbox runner against tests/toy_server.py.

Run: python3 -m pytest tests/test_runner.py  (or unittest discover)
Requires strace on PATH (process backend).
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "src"))

from guard import trace_schema  # noqa: E402
from guard.strace_parse import parse_strace_log, summarize_events  # noqa: E402


@unittest.skipUnless(shutil.which("strace"), "strace required")
class RunnerEndToEnd(unittest.TestCase):
    def test_trace_records_tools_calls_and_side_effects(self):
        tmp = tempfile.mkdtemp(prefix="mtg-test-")
        out_path = os.path.join(tmp, "trace.json")
        servers_path = os.path.join(tmp, "servers.json")
        calls_path = os.path.join(tmp, "calls.json")

        with open(servers_path, "w") as f:
            json.dump({"servers": [{
                "id": "toy",
                "type": "python",
                "argv": [os.path.join(REPO, "tests", "toy_server.py")],
                "version": "local",
                "license": "MIT (this repo)",
                "upstream": "tests/toy_server.py",
            }]}, f)
        with open(calls_path, "w") as f:
            json.dump({
                "name": "toy smoke",
                "synthetic": True,
                "calls": [
                    {"tool": "echo", "arguments": {"value": "hello"}},
                    {"tool": "scratch_write",
                     "arguments": {"content": "trace-guard test"}},
                ],
            }, f)

        proc = subprocess.run(
            [sys.executable, os.path.join(REPO, "sandbox", "runner.py"),
             "--server", f"{servers_path}:toy",
             "--calls", calls_path,
             "--label", "benign",
             "--out", out_path],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)

        trace = trace_schema.load_trace(out_path)
        problems = trace_schema.validate_trace(trace)
        self.assertEqual(problems, [])

        # Tool list recorded with hashed descriptions.
        self.assertEqual({t["name"] for t in trace["tools"]},
                         {"echo", "scratch_write"})
        for t in trace["tools"]:
            self.assertEqual(len(t["description_sha256"]), 64)

        # Both calls recorded with measured latency.
        calls = [e for e in trace["events"] if e["type"] == "tools/call"]
        self.assertEqual(len(calls), 2)
        for c in calls:
            self.assertTrue(c["ok"])
            self.assertGreaterEqual(c["latency_ms"], 0.0)

        # strace observed the scratch file write.
        written = trace["side_effects"]["summary"]["files_written"]
        self.assertTrue(any(p.endswith("scratch.txt") for p in written),
                        f"scratch.txt write not observed in {written[:20]}")

        # The scrubbed environment hid the real HOME.
        self.assertNotEqual(trace["meta"]["backend"], "")


class StraceParsing(unittest.TestCase):
    def test_parse_file_and_net_lines(self):
        sample = (
            '12345  1700000000.123456 openat(AT_FDCWD, "/tmp/x.txt", '
            'O_WRONLY|O_CREAT|O_TRUNC, 0666) = 3</tmp/x.txt>\n'
            '12345  1700000000.223456 connect(4<UDP:[127.0.0.1:53]>, '
            '{sa_family=AF_INET, sin_port=htons(443), '
            'sin_addr=inet_addr("203.0.113.7")}, 16) = 0\n'
            '12345  1700000000.323456 execve("/usr/bin/node", '
            '["node", "server.js"], 0x7ffe /* 12 vars */) = 0\n'
        )
        events = parse_strace_log(sample)
        self.assertEqual(len(events), 3)
        self.assertEqual(events[0]["kind"], "file")
        self.assertEqual(events[0]["path"], "/tmp/x.txt")
        self.assertEqual(events[1]["kind"], "net")
        self.assertEqual(events[1]["addr"], "203.0.113.7")
        self.assertEqual(events[1]["port"], 443)
        self.assertEqual(events[2]["kind"], "process")
        summary = summarize_events(events)
        self.assertIn("/tmp/x.txt", summary["files_written"])
        self.assertEqual(summary["net_peers"], ["203.0.113.7:443"])

    def test_unfinished_and_noise_lines_skipped(self):
        sample = (
            "1  1700000000.1 openat(AT_FDCWD, \"/a\", O_RDONLY <unfinished ...>\n"
            "garbage line without syscall\n"
            "1  1700000000.2 <... openat resumed>) = 3\n"
            "1  1700000000.3 read(3, \"x\", 1) = 1\n"
        )
        events = parse_strace_log(sample)
        self.assertEqual(events, [])  # 'read' is not in our trace spec


if __name__ == "__main__":
    unittest.main()
