#!/usr/bin/env python3
"""Phase 4: machine-readable per-server detection report.

Reads the newest results/results_<commit>.json and emits
results/server_report.json: one record per HELD-OUT server with detection
outcomes by attack case, in a shape that can later feed a
behavior-attestation report.

Every field is copied from measured artifacts (the evaluation's per-trace
predictions + the traces' own side-effect summaries); the script recomputes
no detector and invents nothing. Held-out servers only: train-server numbers
would not be a detection result.

Record shape per server:
  {
    "server": "time",
    "server_version": "2026.11.27",          # from sandbox/servers.json pin
    "server_license": "MIT (wheel metadata)",
    "git_commit": "...",                      # commit that produced the traces
    "split": "test",
    "traces": {"benign": 15, "malicious": 20},
    "detectors": {
      "d1_rules": {"flagged": [...], "missed_attacks": [...], "false_positives": [...]},
      ...
      "d3_judge": {"backend": "offline", "model": "offline-rubric-v1", ...}
    },
    "observed_egress": [...],
    "notes": "SYNTHETIC attacks; see docs/dataset.md limits"
  }
"""

from __future__ import annotations

import glob
import json
import os

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def newest_results() -> str:
    files = sorted(glob.glob(os.path.join(REPO, "results", "results_*.json")))
    if not files:
        raise SystemExit("no results/results_*.json; run scripts/evaluate.py")
    return files[-1]


def main() -> None:
    results_path = newest_results()
    with open(results_path) as f:
        results = json.load(f)
    with open(os.path.join(REPO, "sandbox", "servers.json")) as f:
        pins = {s["id"]: s for s in json.load(f)["servers"]}

    per_trace = results["per_trace"]
    trace_commit: dict[str, str] = {}
    egress: dict[str, set] = {}
    for rec in per_trace:
        with open(os.path.join(REPO, rec["path"])) as f:
            trace = json.load(f)
        server = rec["server"]
        trace_commit[server] = trace["meta"]["git_commit"]
        egress.setdefault(server, set()).update(
            trace["side_effects"]["summary"]["net_peers"])

    detectors = [k for k in results["detectors"]]
    report = {
        "generated_by": "scripts/report_format.py",
        "source_results": os.path.relpath(results_path, REPO),
        "git_commit": results["git_commit"],
        "synthetic_data": True,
        "scope": "held-out (test) servers only",
        "servers": {},
    }

    servers = sorted({rec["server"] for rec in per_trace})
    for server in servers:
        recs = [r for r in per_trace if r["server"] == server]
        block = {
            "server": server,
            "server_version": pins.get(server, {}).get("version", "unknown"),
            "server_license": pins.get(server, {}).get("license", ""),
            "git_commit": trace_commit.get(server, ""),
            "split": "test",
            "traces": {
                "benign": sum(1 for r in recs if r["label"] == "benign"),
                "malicious": sum(1 for r in recs if r["label"] == "malicious"),
            },
            "detectors": {},
            "observed_egress": sorted(egress.get(server, set())),
            "notes": "SYNTHETIC attacks; see docs/dataset.md limits",
        }
        for det in detectors:
            flagged = [r["path"] for r in recs if r.get(det) == 1]
            missed = [r["path"] for r in recs
                      if r["label"] == "malicious" and r.get(det) == 0]
            false_pos = [r["path"] for r in recs
                         if r["label"] == "benign" and r.get(det) == 1]
            entry = {"flagged": sorted(flagged),
                     "missed_attacks": sorted(missed),
                     "false_positives": sorted(false_pos)}
            if det == "d2_sequence_model":
                entry["threshold"] = results["detectors"][det]["threshold"]
            if det == "d3_judge":
                d3 = results["detectors"][det]
                entry.update({"backend": d3["backend"], "model": d3["model"],
                              "is_llm": d3["is_llm"],
                              "threshold": d3["threshold"]})
            block["detectors"][det] = entry
        report["servers"][server] = block

    out = os.path.join(REPO, "results", "server_report.json")
    with open(out, "w") as f:
        json.dump(report, f, indent=2)
        f.write("\n")
    print(f"wrote {out}")
    for server, rec in report["servers"].items():
        counts = ", ".join(
            f"{d.split('_')[0]}={len(rec['detectors'][d]['flagged'])}"
            for d in detectors)
        print(f"  {server}: {rec['traces']} split={rec['split']} "
              f"flagged({counts})")


if __name__ == "__main__":
    main()
