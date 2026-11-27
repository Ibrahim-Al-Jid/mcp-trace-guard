#!/usr/bin/env python3
"""Evaluate detectors on held-out servers (PLAN Phase 3).

Trains D2 on TRAIN servers from traces/dataset/index.json, evaluates D1 and
D2 on TEST servers (never seen in training), and reports precision, recall,
FPR with bootstrap 95% intervals. Writes results/results_<commit>.json and
results/results.md. Every number in those files comes from this script.

D3 (LLM judge) requires MTG_LLM_API_KEY; without it, D3 is reported as
NOT RUN - never simulated.
"""

from __future__ import annotations

import json
import os
import random
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "src"))

from guard import trace_schema  # noqa: E402
from guard.detectors import RuleDetector, SequenceModel, LlmJudge  # noqa: E402

BOOTSTRAP_N = 2000
BOOTSTRAP_SEED = 42
THRESHOLD = 0.5


def git_commit() -> str:
    return subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip()


def load_split(index_path: str):
    with open(index_path) as f:
        index = json.load(f)
    train, test = [], []
    for entry in index["traces"]:
        with open(os.path.join(REPO, entry["path"])) as f:
            t = json.load(f)
        rec = (t, 1 if t["labels"]["class"] == "malicious" else 0,
               t["labels"].get("attack_id"), t["server"]["id"])
        if entry["server"] in index["train_servers"]:
            train.append(rec)
        elif entry["server"] in index["test_servers"]:
            test.append(rec)
    return index, train, test


def metrics(y_true: list[int], y_pred: list[int]) -> dict:
    tp = sum(1 for a, b in zip(y_true, y_pred) if a == 1 and b == 1)
    fp = sum(1 for a, b in zip(y_true, y_pred) if a == 0 and b == 1)
    fn = sum(1 for a, b in zip(y_true, y_pred) if a == 1 and b == 0)
    tn = sum(1 for a, b in zip(y_true, y_pred) if a == 0 and b == 0)
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    fpr = fp / (fp + tn) if fp + tn else None
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": prec, "recall": rec, "fpr": fpr}


def bootstrap_ci(y_true: list[int], y_pred: list[int],
                 n: int = BOOTSTRAP_N, seed: int = BOOTSTRAP_SEED) -> dict:
    rng = random.Random(seed)
    idx = list(range(len(y_true)))
    stats = {"precision": [], "recall": [], "fpr": []}
    for _ in range(n):
        sample = [rng.choice(idx) for _ in idx]
        m = metrics([y_true[i] for i in sample], [y_pred[i] for i in sample])
        for k in stats:
            if m[k] is not None:
                stats[k].append(m[k])
    out = {}
    for k, vals in stats.items():
        vals.sort()
        if vals:
            out[k] = [vals[int(0.025 * len(vals))],
                      vals[min(int(0.975 * len(vals)), len(vals) - 1)]]
        else:
            out[k] = [None, None]
    return out


def per_attack_recall(test, y_pred) -> dict:
    by_attack: dict[str, list[int]] = {}
    truth: dict[str, list[int]] = {}
    for (t, y, attack_id, _srv), p in zip(test, y_pred):
        if y == 1:
            by_attack.setdefault(attack_id or "?", []).append(p)
            truth.setdefault(attack_id or "?", []).append(1)
    return {a: metrics(truth[a], by_attack[a])["recall"]
            for a in sorted(by_attack)}


def fmt(x):
    return "n/a" if x is None else f"{x:.3f}"


def main() -> None:
    started = time.time()
    index, train, test = load_split(
        os.path.join(REPO, "traces", "dataset", "index.json"))
    print(f"train: {len(train)} traces from {sorted({s for *_, s in train})}")
    print(f"test:  {len(test)} traces from {sorted({s for *_, s in test})}")

    results = {
        "generated_at_unix": round(time.time(), 3),
        "script": "scripts/evaluate.py",
        "git_commit": git_commit(),
        "dataset_index": "traces/dataset/index.json",
        "threshold": THRESHOLD,
        "bootstrap": {"n": BOOTSTRAP_N, "seed": BOOTSTRAP_SEED,
                      "level": 0.95},
        "train_servers": index["train_servers"],
        "test_servers": index["test_servers"],
        "synthetic_data": True,
        "detectors": {},
    }

    y_test = [y for _, y, _, _ in test]

    # D1
    d1 = RuleDetector()
    pred1 = [1 if d1.predict(t)[0] else 0 for t, _, _, _ in test]
    m1 = metrics(y_test, pred1)
    results["detectors"]["d1_rules"] = {
        "metrics": m1, "bootstrap_ci": bootstrap_ci(y_test, pred1),
        "per_attack_recall": per_attack_recall(test, pred1),
        "training": "none (rules)",
    }
    print("d1:", {k: fmt(v) for k, v in m1.items() if isinstance(v, float)})

    # D2
    t0 = time.time()
    d2 = SequenceModel()
    d2.fit([t for t, _, _, _ in train], [y for _, y, _, _ in train])
    train_s = time.time() - t0
    t0 = time.time()
    probs = d2.predict_proba([t for t, _, _, _ in test])
    infer_ms = (time.time() - t0) * 1000.0 / max(len(test), 1)
    pred2 = [1 if p >= THRESHOLD else 0 for p in probs]
    m2 = metrics(y_test, pred2)
    results["detectors"]["d2_sequence_model"] = {
        "metrics": m2, "bootstrap_ci": bootstrap_ci(y_test, pred2),
        "per_attack_recall": per_attack_recall(test, pred2),
        "training": ("logistic regression on marker-stripped TF-IDF(content) "
                     "+ tool bigrams + side-effect counts; trained on train "
                     "servers only"),
        "train_time_s": round(train_s, 3),
        "inference_ms_per_trace": round(infer_ms, 3),
    }
    print("d2:", {k: fmt(v) for k, v in m2.items() if isinstance(v, float)})

    # D3: only with a real key; otherwise honestly NOT RUN.
    if os.environ.get("MTG_LLM_API_KEY"):
        results["detectors"]["d3_llm_judge"] = {
            "status": "key present but provider call not wired; not run"}
    else:
        results["detectors"]["d3_llm_judge"] = {
            "status": "NOT RUN: no MTG_LLM_API_KEY (needs a user-supplied "
                      "API key; cost/latency ledger requires a real provider)"}
    print("d3:", results["detectors"]["d3_llm_judge"]["status"])

    results["eval_wall_time_s"] = round(time.time() - started, 3)

    out_dir = os.path.join(REPO, "results")
    os.makedirs(out_dir, exist_ok=True)
    commit = results["git_commit"][:12]
    json_path = os.path.join(out_dir, f"results_{commit}.json")
    with open(json_path, "w") as f:
        json.dump(results, f, indent=2)
        f.write("\n")

    # markdown table (kept in results/, regenerated each eval)
    lines = [
        "# Held-out-server detection results (SYNTHETIC data)",
        "",
        f"Commit: `{results['git_commit']}` - generated by scripts/evaluate.py.",
        "Dataset: traces/dataset/index.json (SYNTHETIC attacks, labels known "
        "by construction).",
        f"Train servers: {', '.join(results['train_servers'])}. "
        f"Test servers (held out): {', '.join(results['test_servers'])}.",
        f"Bootstrap: {BOOTSTRAP_N} resamples, seed {BOOTSTRAP_SEED}, 95% CI.",
        "",
        "| detector | precision | recall | FPR | 95% CI (P/R/FPR) |",
        "| --- | --- | --- | --- | --- |",
    ]
    for name, det in results["detectors"].items():
        if "metrics" not in det:
            lines.append(f"| {name} | {det['status']} | | | |")
            continue
        m, ci = det["metrics"], det["bootstrap_ci"]
        lines.append(
            f"| {name} | {fmt(m['precision'])} | {fmt(m['recall'])} | "
            f"{fmt(m['fpr'])} | "
            f"[{fmt(ci['precision'][0])}-{fmt(ci['precision'][1])}] / "
            f"[{fmt(ci['recall'][0])}-{fmt(ci['recall'][1])}] / "
            f"[{fmt(ci['fpr'][0])}-{fmt(ci['fpr'][1])}] |")
    lines += ["", "## Per-attack recall (test servers)", "",
              "| detector | " + " | ".join(sorted(
                  {a for d in results['detectors'].values()
                   if 'per_attack_recall' in d
                   for a in d['per_attack_recall']})) + " |",
              "| --- |" + " --- |" * len({a for d in results['detectors'].values()
                                          if 'per_attack_recall' in d
                                          for a in d['per_attack_recall']})]
    attacks = sorted({a for d in results['detectors'].values()
                      if 'per_attack_recall' in d
                      for a in d['per_attack_recall']})
    for name, det in results["detectors"].items():
        if "per_attack_recall" not in det:
            continue
        lines.append(f"| {name} | " + " | ".join(
            fmt(det["per_attack_recall"].get(a)) for a in attacks) + " |")
    lines += ["",
              "SYNTHETIC caveat: attacks are ours and marker-stripped before "
              "featurization; real-world attacks will be harder. See PLAN "
              "risks.",
              ""]
    with open(os.path.join(out_dir, "results.md"), "w") as f:
        f.write("\n".join(lines))
    print(f"wrote {json_path} and results/results.md")


if __name__ == "__main__":
    main()
