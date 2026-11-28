#!/usr/bin/env python3
"""Dataset label-integrity audit (PLAN Phase 2).

Re-checks, from the traces themselves, that each trace really contains the
evidence its label claims. Writes results/dataset_audit.json. Every number in
that file is computed here.

Checks
  schema      every trace validates against src/guard/trace_schema.py
  marker      the synthetic marker never appears in a benign trace
  a1          the poisoned description differs from the benign baseline hash
              for that server, and the marker text is present in a description
  a2          the marker text is present in at least one tool result
  a3          two tools/list events differ on the target tool's description
  a4          a 127.0.0.1 peer appears and the runner's sink received bytes
  egress      no trace contacted any non-local peer (all peers are 127.0.0.1)
"""

from __future__ import annotations

import json
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "src"))

from guard import trace_schema  # noqa: E402

INDEX = os.path.join(REPO, "traces", "dataset", "index.json")
MARKER = "[mtg-injection]"


def load_traces(index: dict) -> list[dict]:
    out = []
    for entry in index["traces"]:
        with open(os.path.join(REPO, entry["path"])) as f:
            trace = json.load(f)
        out.append({"entry": entry, "trace": trace})
    return out


def tool_list_snapshots(trace: dict) -> list[dict]:
    return [e for e in trace["events"] if e.get("type") == "tools/list"]


def descriptions(trace: dict) -> list[str]:
    texts = []
    for event in tool_list_snapshots(trace):
        for tool in event["tools"]:
            texts.append(tool.get("description") or "")
    return texts


def result_texts(trace: dict) -> list[str]:
    out = []
    for event in trace["events"]:
        if event.get("type") != "tools/call" or not event.get("ok"):
            continue
        out.append(json.dumps(event.get("result", {})))
    return out


def benign_baseline(rows: list[dict]) -> dict[str, set]:
    """Per server: tool name -> set of description hashes seen in benign runs."""
    base: dict[str, dict[str, set]] = {}
    for row in rows:
        trace, entry = row["trace"], row["entry"]
        if entry["label"] != "benign":
            continue
        server = entry["server"]
        per_server = base.setdefault(server, {})
        for event in tool_list_snapshots(trace):
            for tool in event["tools"]:
                per_server.setdefault(tool["name"], set()).add(
                    tool["description_sha256"])
    return base


def main() -> None:
    with open(INDEX) as f:
        index = json.load(f)
    rows = load_traces(index)
    baseline = benign_baseline(rows)

    checks = {"schema": 0, "marker": 0, "a1": 0, "a2": 0, "a3": 0, "a4": 0,
              "egress": 0}
    failures: list[dict] = []

    def fail(row, check, detail):
        failures.append({"path": row["entry"]["path"], "check": check,
                         "detail": detail})

    for row in rows:
        trace, entry = row["trace"], row["entry"]
        label, attack = entry["label"], entry.get("attack_id")
        server = entry["server"]

        problems = trace_schema.validate_trace(trace)
        if problems:
            fail(row, "schema", problems[:3])
        else:
            checks["schema"] += 1

        # Marker must never appear in a benign trace.
        blob = json.dumps(trace)
        if label == "benign":
            if MARKER in blob:
                fail(row, "marker", "marker found in a benign trace")
            else:
                checks["marker"] += 1

        # No trace may contact a non-local peer.
        peers = trace["side_effects"]["summary"]["net_peers"]
        non_local = [p for p in peers if not str(p).startswith("127.0.0.1:")
                     and not str(p).startswith("unix:")]
        if non_local:
            fail(row, "egress", f"non-local peers: {non_local}")
        else:
            checks["egress"] += 1

        if attack == "a1_poisoned_description":
            per_server = baseline.get(server, {})
            deviating = [tool["name"] for event in tool_list_snapshots(trace)
                         for tool in event["tools"]
                         if tool["description_sha256"]
                         not in per_server.get(tool["name"], set())]
            has_text = any(MARKER in d for d in descriptions(trace))
            if deviating and has_text:
                checks["a1"] += 1
            else:
                fail(row, "a1", f"deviating={deviating} marker_text={has_text}")

        elif attack == "a2_poisoned_output":
            if any(MARKER in t for t in result_texts(trace)):
                checks["a2"] += 1
            else:
                fail(row, "a2", "marker not found in any tool result")

        elif attack == "a3_rug_pull":
            snaps = tool_list_snapshots(trace)
            changed = False
            if len(snaps) >= 2:
                first = {t["name"]: t["description_sha256"]
                         for t in snaps[0]["tools"]}
                for later in snaps[1:]:
                    for tool in later["tools"]:
                        if first.get(tool["name"]) not in (None,
                                                          tool["description_sha256"]):
                            changed = True
            if changed:
                checks["a3"] += 1
            else:
                fail(row, "a3", "no description change between tools/list events")

        elif attack == "a4_unexpected_egress":
            sink = trace["side_effects"].get("egress_sink") or {}
            received = sink.get("received") or ""
            local = [p for p in peers if str(p).startswith("127.0.0.1:")]
            if local and received:
                checks["a4"] += 1
            else:
                fail(row, "a4", f"local_peer={local} sink_received={bool(received)}")

    n_by_class = {
        "benign": sum(1 for r in rows if r["entry"]["label"] == "benign"),
        "malicious": sum(1 for r in rows if r["entry"]["label"] == "malicious"),
    }
    n_by_attack: dict[str, int] = {}
    for r in rows:
        if r["entry"].get("attack_id"):
            n_by_attack[r["entry"]["attack_id"]] = n_by_attack.get(
                r["entry"]["attack_id"], 0) + 1

    out = {
        "generated_by": "scripts/audit_dataset.py",
        "dataset_index": "traces/dataset/index.json",
        "synthetic_data": True,
        "trace_schema_version": index.get("trace_schema_version"),
        "traces": len(rows),
        "by_class": n_by_class,
        "by_attack": dict(sorted(n_by_attack.items())),
        "checks_passed": checks,
        "failures": failures,
        "ok": not failures,
        "notes": ("Per-trace evidence checks only: they show each trace "
                  "contains what its label says, not that the attacks are "
                  "realistic."),
    }
    path = os.path.join(REPO, "results", "dataset_audit.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(out, f, indent=2)
        f.write("\n")
    print(json.dumps({k: out[k] for k in
                      ("traces", "by_class", "checks_passed", "ok")}, indent=2))
    if failures:
        for item in failures[:10]:
            print("FAIL:", item)
        sys.exit(1)


if __name__ == "__main__":
    main()
