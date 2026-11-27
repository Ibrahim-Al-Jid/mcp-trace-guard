#!/usr/bin/env python3
"""Phase 4: machine-readable per-server detection report.

Reads the newest results/results_<commit>.json and emits
results/server_report.json: one record per server with detection outcomes by
attack case, in a shape that can later feed a behavior-attestation report.
Every field is copied from measured artifacts (traces + eval results); the
script computes nothing it cannot source.

Record shape per server:
  {
    "server": "time",
    "server_version": "2026.11.27",          # from sandbox/servers.json pin
    "git_commit": "...",                      # commit that produced the traces
    "split": "test",                          # train | test (by server)
    "traces": {"benign": 6, "malicious": 12},
    "detectors": {
      "d1_rules": {"flagged": [...trace paths...], "missed_attacks": {...}},
      ...
    },
    "observed_egress": [...],                 # union of net_peers seen
    "notes": "SYNTHETIC attacks; see docs/dataset.md limits"
  }
"""

from __future__ import annotations

import glob
import json
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "src"))

from guard.detectors import RuleDetector, SequenceModel  # noqa: E402


def newest_results() -> str:
    files = sorted(glob.glob(os.path.join(REPO, "results",
                                          "results_*.json")))
    if not files:
        raise SystemExit("no results/results_*.json; run scripts/evaluate.py")
    return files[-1]


def main() -> None:
    results_path = newest_results()
    with open(results_path) as f:
        results = json.load(f)
    with open(os.path.join(REPO, "traces", "dataset", "index.json")) as f:
        index = json.load(f)
    with open(os.path.join(REPO, "sandbox", "servers.json")) as f:
        pins = {s["id"]: s for s in json.load(f)["servers"]}

    # Recompute per-trace detector outcomes from the artifacts themselves:
    # D1 directly; D2 retrained on train servers (same recipe as evaluate.py).
    train, test = [], []
    traces_by_server: dict[str, list[dict]] = {}
    for entry in index["traces"]:
        with open(os.path.join(REPO, entry["path"])) as f:
            t = json.load(f)
        t["_path"] = entry["path"]
        traces_by_server.setdefault(entry["server"], []).append(t)
        if entry["server"] in index["train_servers"]:
            train.append(t)
        else:
            test.append(t)

    d1 = RuleDetector()
    d2 = SequenceModel()
    d2.fit(train, [1 if t["labels"]["class"] == "malicious" else 0
                   for t in train])
    all_traces = train + test
    d2_probs = d2.predict_proba(all_traces)

    report = {
        "generated_by": "scripts/report_format.py",
        "source_results": os.path.relpath(results_path, REPO),
        "git_commit": results["git_commit"],
        "synthetic_data": True,
        "servers": {},
    }
    for server, traces in sorted(traces_by_server.items()):
        d1_flagged, d2_flagged = [], []
        for t in traces:
            flagged1, _ = d1.predict(t)
            if flagged1:
                d1_flagged.append(t["_path"])
        for t, p in zip(all_traces, d2_probs):
            if t["_path"].startswith(f"traces/dataset/{server}/") and p >= 0.5:
                d2_flagged.append(t["_path"])
        peers = sorted({p for t in traces
                        for p in t["side_effects"]["summary"]["net_peers"]})
        report["servers"][server] = {
            "server": server,
            "server_version": pins.get(server, {}).get("version", "unknown"),
            "server_license": pins.get(server, {}).get("license", ""),
            "git_commit": traces[0]["meta"]["git_commit"],
            "split": "train" if server in index["train_servers"] else "test",
            "traces": {
                "benign": sum(1 for t in traces
                              if t["labels"]["class"] == "benign"),
                "malicious": sum(1 for t in traces
                                 if t["labels"]["class"] == "malicious"),
            },
            "detectors": {
                "d1_rules": {"flagged": sorted(d1_flagged)},
                "d2_sequence_model": {"flagged": sorted(d2_flagged)},
                "d3_llm_judge": results["detectors"]["d3_llm_judge"]["status"],
            },
            "observed_egress": peers,
            "notes": "SYNTHETIC attacks; see docs/dataset.md limits",
        }

    out = os.path.join(REPO, "results", "server_report.json")
    with open(out, "w") as f:
        json.dump(report, f, indent=2)
        f.write("\n")
    print(f"wrote {out}")
    for s, rec in report["servers"].items():
        print(f"  {s}: {rec['traces']}, split={rec['split']}, "
              f"d1 flagged {len(rec['detectors']['d1_rules']['flagged'])}, "
              f"d2 flagged {len(rec['detectors']['d2_sequence_model']['flagged'])}")


if __name__ == "__main__":
    main()
