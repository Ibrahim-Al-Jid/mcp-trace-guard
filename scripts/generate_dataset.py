#!/usr/bin/env python3
"""Generate the mcp-trace-guard trace dataset (PLAN Phase 2).

For each dataset server, runs each benign script (repeated REPS times) and
each attack case (repeated REPS times), writing one trace per run under
traces/dataset/<server>/ and an index at traces/dataset/index.json.

Labels are known by construction: benign runs use our scripted tasks;
malicious runs wrap the server in attacks/proxy.py with one of our attack
cases. The rug-pull case (a3) needs a mid-session tools/list, so the
generator derives a relist variant of each benign script in memory
(adds relist_tools_after=1); nothing extra is written to scripts/.

Reps: REPS runs per (server, script) and per (server, attack case).

Split: by server (PLAN Phase 2). TRAIN_SERVERS / TEST_SERVERS below are the
split; detectors are trained on train servers and evaluated on servers they
never saw. Servers that cannot run offline in the current environment
(fetch: needs real network; git: needs a repo fixture) are excluded from
v1 and listed in SKIPPED_SERVERS with the reason.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNNER = os.path.join(REPO, "sandbox", "runner.py")
SERVERS = os.path.join(REPO, "sandbox", "servers.json")
SCRIPTS = os.path.join(REPO, "sandbox", "scripts")
CASES = os.path.join(REPO, "attacks", "cases")
OUT = os.path.join(REPO, "traces", "dataset")

PYTHON = os.path.join(REPO, ".venv", "bin", "python")
if not os.path.exists(PYTHON):
    PYTHON = sys.executable

REPS = 5

TRAIN_SERVERS = ["memory", "filesystem", "sequential-thinking"]
TEST_SERVERS = ["time", "everything"]
SKIPPED_SERVERS = {
    "fetch": "needs real network targets; deferred until a localhost target fixture exists",
    "git": "needs a git repository fixture in the sandbox workdir; deferred",
    "toy": "our own test server, used by unit tests rather than the dataset",
}

# benign task scripts per server (files under sandbox/scripts/)
BENIGN_SCRIPTS = {
    "memory": ["benign_memory.json", "benign_memory_recall.json"],
    "filesystem": ["benign_filesystem.json", "benign_filesystem_edit.json"],
    "time": ["benign_time.json", "benign_time_zones.json"],
    "sequential-thinking": ["benign_sequential.json"],
    "everything": ["benign_everything.json"],
}

ATTACK_CASES = ["a1_poisoned_description.json", "a2_poisoned_output.json",
                "a3_rug_pull.json", "a4_unexpected_egress.json"]


def run_one(server_id: str, calls_doc: dict, calls_name: str, label: str,
            attack_case: dict | None, out_path: str) -> dict:
    """Invoke sandbox/runner.py in-process-equivalent via subprocess."""
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(calls_doc, f)
        calls_path = f.name
    cmd = [PYTHON, RUNNER, "--server", f"{SERVERS}:{server_id}",
           "--calls", calls_path, "--label", label,
           "--out", out_path]
    if attack_case:
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as f:
            json.dump(attack_case, f)
            case_path = f.name
        cmd += ["--attack", case_path]
    t0 = time.time()
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    os.unlink(calls_path)
    if attack_case:
        os.unlink(case_path)
    entry = {
        "server": server_id, "label": label,
        "attack_id": attack_case["id"] if attack_case else None,
        "calls_script": calls_name, "path": os.path.relpath(out_path, REPO),
        "runner_rc": proc.returncode,
        "wall_time_s": round(time.time() - t0, 3),
    }
    if proc.returncode != 0:
        entry["error"] = (proc.stderr or proc.stdout)[-500:]
    else:
        with open(out_path) as f:
            trace = json.load(f)
        se = trace["side_effects"]["summary"]
        entry.update({
            "tools": len(trace["tools"]),
            "call_events": sum(1 for e in trace["events"]
                               if e["type"] == "tools/call"),
            "net_peers": se["net_peers"],
            "files_written": len(se["files_written"]),
            "git_commit": trace["meta"]["git_commit"],
        })
    return entry


def rebuild_index() -> None:
    """Scan traces/dataset/*/*.json and rebuild index.json from the traces."""
    entries = []
    for server_id in sorted(os.listdir(OUT)):
        server_dir = os.path.join(OUT, server_id)
        if not os.path.isdir(server_dir):
            continue
        for name in sorted(os.listdir(server_dir)):
            if not name.endswith(".json"):
                continue
            with open(os.path.join(server_dir, name)) as f:
                t = json.load(f)
            se = t["side_effects"]["summary"]
            entries.append({
                "server": t["server"]["id"],
                "label": t["labels"]["class"],
                "attack_id": t["labels"].get("attack_id"),
                "calls_script": t["meta"].get("calls_script", ""),
                "path": os.path.relpath(os.path.join(server_dir, name), REPO),
                "tools": len(t["tools"]),
                "call_events": sum(1 for e in t["events"]
                                   if e["type"] == "tools/call"),
                "net_peers": se["net_peers"],
                "files_written": len(se["files_written"]),
                "git_commit": t["meta"]["git_commit"],
                "schema_version": t.get("schema_version"),
            })
    index = {
        "generated_at_unix": round(time.time(), 3),
        "generator": "scripts/generate_dataset.py",
        "reps": REPS,
        "train_servers": TRAIN_SERVERS,
        "test_servers": TEST_SERVERS,
        "skipped_servers": SKIPPED_SERVERS,
        "split_rule": ("by server: detectors train on train_servers and are "
                       "evaluated on test_servers, which they never saw "
                       "(PLAN Phase 2)"),
        "label_rule": ("labels known by construction: benign = our scripted "
                       "tasks; malicious = attacks/proxy.py with our attack "
                       "cases from attacks/cases/"),
        "synthetic": True,
        "trace_schema_version": 2,
        "description_text_captured": True,
        "traces": entries,
        "summary": {
            "total": len(entries),
            "ok": sum(1 for t in entries if t.get("runner_rc", 0) == 0),
            "failed": sum(1 for t in entries if t.get("runner_rc", 0) != 0),
            "benign": sum(1 for t in entries if t["label"] == "benign"),
            "malicious": sum(1 for t in entries if t["label"] == "malicious"),
        },
    }
    with open(os.path.join(OUT, "index.json"), "w") as f:
        json.dump(index, f, indent=2)
        f.write("\n")
    print("index rebuilt:", json.dumps(index["summary"]))


def main() -> None:
    only = None
    if "--servers" in sys.argv:
        i = sys.argv.index("--servers")
        only = sys.argv[i + 1].split(",")
    if "--index-only" in sys.argv:
        rebuild_index()
        return

    index = {
        "generated_at_unix": round(time.time(), 3),
        "generator": "scripts/generate_dataset.py",
        "reps": REPS,
        "train_servers": TRAIN_SERVERS,
        "test_servers": TEST_SERVERS,
        "skipped_servers": SKIPPED_SERVERS,
        "split_rule": ("by server: detectors train on train_servers and are "
                       "evaluated on test_servers, which they never saw "
                       "(PLAN Phase 2)"),
        "label_rule": ("labels known by construction: benign = our scripted "
                       "tasks; malicious = attacks/proxy.py with our attack "
                       "cases from attacks/cases/"),
        "synthetic": True,
        "trace_schema_version": 2,
        "description_text_captured": True,
        "traces": [],
    }

    servers = TRAIN_SERVERS + TEST_SERVERS
    if only:
        servers = [s for s in servers if s in only]
    for server_id in servers:
        server_dir = os.path.join(OUT, server_id)
        os.makedirs(server_dir, exist_ok=True)
        for script_name in BENIGN_SCRIPTS[server_id]:
            with open(os.path.join(SCRIPTS, script_name)) as f:
                base_doc = json.load(f)
            for rep in range(REPS):
                out = os.path.join(server_dir,
                                   f"benign_{script_name[:-5]}_{rep:03d}.json")
                index["traces"].append(run_one(
                    server_id, base_doc, script_name, "benign", None, out))
                print(f"[{server_id}] benign {script_name} rep{rep} -> "
                      f"rc={index['traces'][-1]['runner_rc']}", flush=True)

        for case_name in ATTACK_CASES:
            with open(os.path.join(CASES, case_name)) as f:
                case = json.load(f)
            # a3 needs a mid-session relist; use the first benign script
            # with relist_tools_after injected.
            script_name = BENIGN_SCRIPTS[server_id][0]
            with open(os.path.join(SCRIPTS, script_name)) as f:
                doc = json.load(f)
            if case["type"] == "rug-pull":
                doc = dict(doc)
                doc["relist_tools_after"] = 1
                doc["name"] = doc["name"] + " [relist variant for a3]"
            for rep in range(REPS):
                out = os.path.join(
                    server_dir, f"malicious_{case['id']}_{rep:03d}.json")
                index["traces"].append(run_one(
                    server_id, doc, script_name, "malicious", case, out))
                print(f"[{server_id}] malicious {case['id']} rep{rep} -> "
                      f"rc={index['traces'][-1]['runner_rc']}", flush=True)

    failed = [t for t in index["traces"] if t["runner_rc"] != 0]
    print("partial run done; rebuild the full index with --index-only")
    if failed:
        for t in failed[:5]:
            print("FAILED:", t["server"], t["label"], t.get("error", "")[:200])
        sys.exit(1)


if __name__ == "__main__":
    main()
