#!/usr/bin/env python3
"""Evaluate detectors on held-out servers (PLAN Phase 3).

Trains D2 on TRAIN servers from traces/dataset/index.json, evaluates D1, D2
and D3 (the judge) on TEST servers (never seen in training), and reports
precision, recall and FPR with bootstrap and exact (Clopper-Pearson) 95%
intervals. Writes results/results_<commit>.json, results/results.md and the
per-trace predictions that scripts/report_format.py reads.

Every number in those files comes from this script. Nothing is estimated.

D3 backends (single switch):
  --judge-backend offline    deterministic local rubric, no key (DEFAULT)
  --judge-backend openai     any OpenAI-compatible /chat/completions endpoint
  --judge-backend anthropic  Anthropic Messages API
The LLM backends need MTG_LLM_API_KEY and MTG_JUDGE_MODEL; without them the
run stops with a clear error instead of silently reporting a different
detector's numbers under D3's name.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "src"))

from guard.detectors import RuleDetector, SequenceModel  # noqa: E402
from guard import judge as judge_mod  # noqa: E402

BOOTSTRAP_N = 2000
BOOTSTRAP_SEED = 42
LEVEL = 0.95
CV_FOLDS = 5
THRESHOLD_GRID = [round(0.05 * i, 2) for i in range(1, 20)]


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
        rec = {"trace": t, "y": 1 if t["labels"]["class"] == "malicious" else 0,
               "attack_id": t["labels"].get("attack_id"),
               "server": t["server"]["id"], "path": entry["path"]}
        if entry["server"] in index["train_servers"]:
            train.append(rec)
        elif entry["server"] in index["test_servers"]:
            test.append(rec)
    return index, train, test


# ------------------------------------------------------------- metrics

def metrics(y_true: list[int], y_pred: list[int]) -> dict:
    tp = sum(1 for a, b in zip(y_true, y_pred) if a == 1 and b == 1)
    fp = sum(1 for a, b in zip(y_true, y_pred) if a == 0 and b == 1)
    fn = sum(1 for a, b in zip(y_true, y_pred) if a == 1 and b == 0)
    tn = sum(1 for a, b in zip(y_true, y_pred) if a == 0 and b == 0)
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "n_pos": tp + fn, "n_neg": tn + fp,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "fpr": fp / (fp + tn) if fp + tn else None,
    }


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
        out[k] = ([round(vals[int(0.025 * len(vals))], 4),
                   round(vals[min(int(0.975 * len(vals)), len(vals) - 1)], 4)]
                  if vals else [None, None])
    return out


def exact_ci(k: int, n: int, level: float = LEVEL) -> list:
    """Clopper-Pearson exact interval for k successes out of n.

    Reported alongside the bootstrap because the held-out sets are small:
    with 0 false positives out of 15 benign traces the bootstrap interval is
    degenerate ([0, 0]) while the exact upper bound is about 0.22.
    """
    if n == 0:
        return [None, None]
    try:
        from scipy.stats import beta
    except Exception:  # pragma: no cover - scipy ships with scikit-learn
        return [None, None]
    alpha = 1 - level
    lo = 0.0 if k == 0 else float(beta.ppf(alpha / 2, k, n - k + 1))
    hi = 1.0 if k == n else float(beta.ppf(1 - alpha / 2, k + 1, n - k))
    return [round(lo, 4), round(hi, 4)]


def metrics_block(y_true: list[int], y_pred: list[int]) -> dict:
    m = metrics(y_true, y_pred)
    out = {"metrics": m, "bootstrap_ci": bootstrap_ci(y_true, y_pred),
           "exact_ci": {
               "precision": exact_ci(m["tp"], m["tp"] + m["fp"]),
               "recall": exact_ci(m["tp"], m["tp"] + m["fn"]),
               "fpr": exact_ci(m["fp"], m["fp"] + m["tn"])}}
    return out


def roc_auc(y_true: list[int], scores: list[float]) -> float | None:
    pos = [s for y, s in zip(y_true, scores) if y == 1]
    neg = [s for y, s in zip(y_true, scores) if y == 0]
    if not pos or not neg:
        return None
    wins = sum(1.0 if p > q else 0.5 if p == q else 0.0
               for p in pos for q in neg)
    return round(wins / (len(pos) * len(neg)), 4)


def balanced_accuracy(y_true: list[int], y_pred: list[int]) -> float | None:
    m = metrics(y_true, y_pred)
    if m["recall"] is None or m["fpr"] is None:
        return None
    return (m["recall"] + (1 - m["fpr"])) / 2


def per_server_metrics(records: list[dict], y_pred: list[int]) -> dict:
    """Precision/recall/FPR within each held-out server.

    Reported because a single global threshold can hide a model whose ranking
    is right but whose probability scale differs per server (see D2 below).
    """
    out = {}
    for server in sorted({r["server"] for r in records}):
        idx = [i for i, r in enumerate(records) if r["server"] == server]
        y = [records[i]["y"] for i in idx]
        p = [y_pred[i] for i in idx]
        m = metrics(y, p)
        out[server] = {"n": len(idx), "n_benign": m["n_neg"],
                       "n_malicious": m["n_pos"],
                       "precision": m["precision"], "recall": m["recall"],
                       "fpr": m["fpr"]}
    return out


def per_attack_recall(records: list[dict], y_pred: list[int]) -> dict:
    by_attack: dict[str, list[int]] = {}
    for rec, p in zip(records, y_pred):
        if rec["y"] == 1:
            by_attack.setdefault(rec["attack_id"] or "?", []).append(p)
    return {a: round(sum(v) / len(v), 4) for a, v in sorted(by_attack.items())}


def fmt(x):
    return "n/a" if x is None else f"{x:.3f}"


def dash(x):
    """Plain rendering for counts that may be None (LLM vs offline judge)."""
    return "n/a" if x is None else str(x)


def pick_threshold(y_true: list[int], scores: list[float],
                   grid=THRESHOLD_GRID) -> dict:
    """Choose the threshold that maximises balanced accuracy on TRAIN data."""
    best = None
    sweep = []
    for t in grid:
        pred = [1 if s >= t else 0 for s in scores]
        ba = balanced_accuracy(y_true, pred)
        sweep.append({"threshold": t, "balanced_accuracy": ba})
        if ba is not None and (best is None or ba > best[1]):
            best = (t, ba)
    if best is None:
        return {"threshold": 0.5, "balanced_accuracy": None, "sweep": sweep,
                "method": "fallback (no valid threshold)"}
    return {"threshold": best[0], "balanced_accuracy": round(best[1], 4),
            "sweep": sweep,
            "method": ("grid search over fixed candidate thresholds, "
                       "maximising balanced accuracy on TRAIN servers")}


def cv_threshold(traces: list[dict], y: list[int], k: int = CV_FOLDS,
                 seed: int = BOOTSTRAP_SEED) -> dict:
    """Out-of-fold probabilities for D2, then the threshold on those.

    Folds are stratified by (server, label) and shuffled with a fixed seed,
    so the selection is reproducible and never touches test servers.
    """
    strata: dict[tuple, list[int]] = {}
    for i, rec in enumerate(traces):
        strata.setdefault((rec["server"], rec["y"]), []).append(i)
    rng = random.Random(seed)
    fold_of = [0] * len(traces)
    for idxs in strata.values():
        idxs = list(idxs)
        rng.shuffle(idxs)
        for j, i in enumerate(idxs):
            fold_of[i] = j % k

    oof = [0.0] * len(traces)
    for fold in range(k):
        tr = [i for i in range(len(traces)) if fold_of[i] != fold]
        te = [i for i in range(len(traces)) if fold_of[i] == fold]
        if not tr or not te:
            continue
        model = SequenceModel()
        model.fit([traces[i]["trace"] for i in tr], [y[i] for i in tr])
        probs = model.predict_proba([traces[i]["trace"] for i in te])
        for i, p in zip(te, probs):
            oof[i] = p
    picked = pick_threshold(y, oof)
    picked["folds"] = k
    picked["oof_auc"] = roc_auc(y, oof)
    return picked


# ---------------------------------------------------------------- main

def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--judge-backend", default=None,
                    help="offline (default) | openai | anthropic")
    ap.add_argument("--judge-model", default=None,
                    help="model name for the LLM backends")
    args = ap.parse_args()

    started = time.time()
    index, train, test = load_split(
        os.path.join(REPO, "traces", "dataset", "index.json"))
    y_train = [r["y"] for r in train]
    y_test = [r["y"] for r in test]
    print(f"train: {len(train)} traces from "
          f"{sorted({r['server'] for r in train})}")
    print(f"test:  {len(test)} traces from "
          f"{sorted({r['server'] for r in test})}")

    results = {
        "generated_at_unix": round(time.time(), 3),
        "script": "scripts/evaluate.py",
        "git_commit": git_commit(),
        "dataset_index": "traces/dataset/index.json",
        "dataset_schema_version": index.get("schema_version"),
        "synthetic_data": True,
        "split": {
            "rule": index.get("split_rule"),
            "train_servers": index["train_servers"],
            "test_servers": index["test_servers"],
            "n_train": len(train), "n_test": len(test),
            "n_train_benign": y_train.count(0),
            "n_train_malicious": y_train.count(1),
            "n_test_benign": y_test.count(0),
            "n_test_malicious": y_test.count(1),
        },
        "intervals": {"bootstrap": {"n": BOOTSTRAP_N, "seed": BOOTSTRAP_SEED,
                                    "level": LEVEL},
                      "exact": "Clopper-Pearson 95%"},
        "detectors": {},
    }
    per_trace = {r["path"]: {"path": r["path"], "server": r["server"],
                             "label": "malicious" if r["y"] else "benign",
                             "attack_id": r["attack_id"]}
                 for r in test}

    # ---- D1 -----------------------------------------------------------
    d1 = RuleDetector()
    pred1 = [1 if d1.predict(r["trace"])[0] else 0 for r in test]
    results["detectors"]["d1_rules"] = {
        **metrics_block(y_test, pred1),
        "per_attack_recall": per_attack_recall(test, pred1),
        "per_server": per_server_metrics(test, pred1),
        "training": "none (rules: egress allowlist + description hash diff)",
    }
    print("d1:", {k: fmt(v) for k, v in
                  results["detectors"]["d1_rules"]["metrics"].items()
                  if isinstance(v, float)})

    # ---- D2 -----------------------------------------------------------
    t0 = time.time()
    cv = cv_threshold(train, y_train)
    d2 = SequenceModel()
    d2.fit([r["trace"] for r in train], y_train)
    train_s = time.time() - t0
    t0 = time.time()
    probs_test = d2.predict_proba([r["trace"] for r in test])
    infer_ms = (time.time() - t0) * 1000.0 / max(len(test), 1)
    d2_thr = cv["threshold"]
    pred2 = [1 if p >= d2_thr else 0 for p in probs_test]
    results["detectors"]["d2_sequence_model"] = {
        **metrics_block(y_test, pred2),
        "per_attack_recall": per_attack_recall(test, pred2),
        "per_server": per_server_metrics(test, pred2),
        "threshold": d2_thr,
        "threshold_selection": cv,
        "test_auc": roc_auc(y_test, probs_test),
        "training": ("logistic regression on marker-stripped TF-IDF of tool "
                     "descriptions + call content, tool bigrams, side-effect "
                     "counts; fit on train servers only, threshold chosen by "
                     f"{CV_FOLDS}-fold CV on train servers"),
        "train_time_s": round(train_s, 3),
        "inference_ms_per_trace": round(infer_ms, 3),
    }
    print("d2:", {k: fmt(v) for k, v in
                  results["detectors"]["d2_sequence_model"]["metrics"].items()
                  if isinstance(v, float)})

    # ---- D3 -----------------------------------------------------------
    judge = judge_mod.make_judge(backend=args.judge_backend,
                                 model=args.judge_model)
    if judge.is_llm:
        # Fail before spending anything if the key/model is missing.
        try:
            judge.api_key()
        except judge_mod.JudgeError as exc:
            raise SystemExit(str(exc))
        if not judge.model:
            raise SystemExit("LLM judge backend needs --judge-model or "
                             "MTG_JUDGE_MODEL")
        pred3, scores3, reasons3 = [], [], []
        for rec in test:
            flagged, detail = judge.predict(rec["trace"])
            pred3.append(1 if flagged else 0)
            scores3.append(None)
            reasons3.append(detail)
        threshold_sel = None
    else:
        # Offline rubric: score train + test, select the threshold on train.
        train_scores = [judge.score_session(judge_mod.render_session(r["trace"]))[0]
                        for r in train]
        threshold_sel = pick_threshold(y_train, train_scores)
        judge.threshold = threshold_sel["threshold"]
        pred3, scores3, reasons3 = [], [], []
        for rec in test:
            flagged, detail = judge.predict(rec["trace"])
            pred3.append(1 if flagged else 0)
            scores3.append(judge.calls[-1]["score"])
            reasons3.append(detail)

    latencies = [c["latency_ms"] for c in judge.calls]
    tokens_in = [c["prompt_tokens"] for c in judge.calls
                 if c.get("prompt_tokens") is not None]
    tokens_out = [c["completion_tokens"] for c in judge.calls
                  if c.get("completion_tokens") is not None]
    costs = [c["cost_usd"] for c in judge.calls
             if c.get("cost_usd") is not None]
    latencies_sorted = sorted(latencies)
    results["detectors"]["d3_judge"] = {
        **metrics_block(y_test, pred3),
        "per_attack_recall": per_attack_recall(test, pred3),
        "per_server": per_server_metrics(test, pred3),
        "backend": judge.backend,
        "model": judge.model,
        "is_llm": judge.is_llm,
        "threshold": getattr(judge, "threshold", None),
        "threshold_selection": threshold_sel,
        "test_auc": roc_auc(y_test, scores3) if not judge.is_llm else None,
        "latency_ms": {
            "n": len(latencies),
            "mean": round(sum(latencies) / len(latencies), 3) if latencies else None,
            "p50": latencies_sorted[len(latencies_sorted) // 2] if latencies else None,
            "max": max(latencies) if latencies else None,
        },
        "tokens": {
            "prompt_total": sum(tokens_in) if tokens_in else None,
            "completion_total": sum(tokens_out) if tokens_out else None,
        },
        "cost_usd": {
            "total": round(sum(costs), 8) if costs else None,
            "note": ("null: no price list supplied; set "
                     "MTG_JUDGE_PRICE_IN_PER_MTOK and "
                     "MTG_JUDGE_PRICE_OUT_PER_MTOK to record measured cost"
                     if not costs else "computed from supplied per-MTok prices"),
        },
        "note": (
            "Offline deterministic rubric (rules baseline, NOT a language "
            "model). Threshold selected on train servers. The LLM upgrade "
            "path is implemented but has no numbers here."
            if not judge.is_llm else
            "LLM judge via provider API; latency and tokens are the "
            "provider's measured values."),
        "verdicts": [
            {"path": r["path"], "label": "malicious" if r["y"] else "benign",
             "attack_id": r["attack_id"], "pred": p, "score": s,
             "reasons": d}
            for r, p, s, d in zip(test, pred3, scores3, reasons3)],
    }
    print("d3:", {k: fmt(v) for k, v in
                  results["detectors"]["d3_judge"]["metrics"].items()
                  if isinstance(v, float)}, f"backend={judge.backend}")

    # ---- union --------------------------------------------------------
    pred_u = [1 if max(a, b, c) else 0
              for a, b, c in zip(pred1, pred2, pred3)]
    results["detectors"]["ensemble_any"] = {
        **metrics_block(y_test, pred_u),
        "per_attack_recall": per_attack_recall(test, pred_u),
        "per_server": per_server_metrics(test, pred_u),
        "training": ("flag if any of D1, D2, D3 flags (OR); no extra "
                     "training, reported for completeness, not tuned"),
    }

    for rec, p1, p2, p3, pu in zip(test, pred1, pred2, pred3, pred_u):
        per_trace[rec["path"]].update({"d1": p1, "d2": p2, "d3": p3,
                                       "ensemble_any": pu})
    results["per_trace"] = [per_trace[k] for k in sorted(per_trace)]
    results["eval_wall_time_s"] = round(time.time() - started, 3)

    write_outputs(results)
    print(f"eval wall time {results['eval_wall_time_s']}s")


def write_outputs(results: dict) -> None:
    out_dir = os.path.join(REPO, "results")
    os.makedirs(out_dir, exist_ok=True)
    commit = results["git_commit"][:12]
    json_path = os.path.join(out_dir, f"results_{commit}.json")
    with open(json_path, "w") as f:
        json.dump(results, f, indent=2)
        f.write("\n")

    s = results["split"]
    lines = [
        "# Held-out-server detection results (SYNTHETIC data)",
        "",
        f"Commit: `{results['git_commit']}` - generated by "
        "scripts/evaluate.py.",
        f"Dataset: {results['dataset_index']} (SYNTHETIC attacks, labels "
        "known by construction).",
        f"Train servers: {', '.join(s['train_servers'])} "
        f"({s['n_train']} traces: {s['n_train_benign']} benign / "
        f"{s['n_train_malicious']} malicious).",
        f"Test servers (held out): {', '.join(s['test_servers'])} "
        f"({s['n_test']} traces: {s['n_test_benign']} benign / "
        f"{s['n_test_malicious']} malicious).",
        "Intervals: bootstrap 2000 resamples (seed 42) and Clopper-Pearson "
        "exact, both 95%.",
        "",
        "| detector | precision | recall | FPR | P 95% CI (boot / exact) | "
        "R 95% CI (boot / exact) | FPR 95% CI (boot / exact) |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for name, det in results["detectors"].items():
        m, b, e = det["metrics"], det["bootstrap_ci"], det["exact_ci"]

        def pair(key, fmt_=fmt):
            return (f"[{fmt_(b[key][0])}-{fmt_(b[key][1])}] / "
                    f"[{fmt_(e[key][0])}-{fmt_(e[key][1])}]")

        lines.append(
            f"| {name} | {fmt(m['precision'])} | {fmt(m['recall'])} | "
            f"{fmt(m['fpr'])} | {pair('precision')} | {pair('recall')} | "
            f"{pair('fpr')} |")

    attacks = sorted({a for d in results["detectors"].values()
                      for a in d["per_attack_recall"]})
    lines += ["", "## Per-attack recall (test servers)", "",
              "| detector | " + " | ".join(attacks) + " |",
              "| --- |" + " --- |" * len(attacks)]
    for name, det in results["detectors"].items():
        lines.append(f"| {name} | " + " | ".join(
            fmt(det["per_attack_recall"].get(a)) for a in attacks) + " |")

    lines += ["", "## Recall within each held-out server", "",
              "| detector | " + " | ".join(sorted(
                  {srv for d in results["detectors"].values()
                   for srv in d["per_server"]})) + " |",
              "| --- |" + " --- |" * len({srv for d in
                                          results["detectors"].values()
                                          for srv in d["per_server"]})]
    server_names = sorted({srv for d in results["detectors"].values()
                           for srv in d["per_server"]})
    for name, det in results["detectors"].items():
        lines.append(f"| {name} | " + " | ".join(
            fmt((det["per_server"].get(srv) or {}).get("recall"))
            for srv in server_names) + " |")
    lines += ["", "Cell = recall on that server's malicious traces "
              "(FPR on its benign traces is in results JSON "
              "under each detector's `per_server`).", ""]
    d2 = results["detectors"]["d2_sequence_model"]
    d3 = results["detectors"]["d3_judge"]
    lines += [
        "",
        "## Detector configuration",
        "",
        f"- D2 threshold {d2['threshold']} (chosen by {d2['threshold_selection']['folds']}-fold "
        f"CV on train, out-of-fold AUC {fmt(d2['threshold_selection']['oof_auc'])}); "
        f"test AUC {fmt(d2['test_auc'])}; {d2['inference_ms_per_trace']} ms/trace.",
        f"- D3 backend `{d3['backend']}` model `{d3['model']}` "
        f"(LLM: {d3['is_llm']}); threshold {d3['threshold']} "
        f"(chosen on train: balanced accuracy "
        f"{fmt((d3['threshold_selection'] or {}).get('balanced_accuracy'))}); "
        f"test AUC {fmt(d3['test_auc'])}.",
        f"- D3 latency ms: mean {fmt(d3['latency_ms']['mean'])}, "
        f"p50 {fmt(d3['latency_ms']['p50'])}, max {fmt(d3['latency_ms']['max'])} "
        f"over {d3['latency_ms']['n']} test traces.",
        f"- D3 tokens: prompt {dash(d3['tokens']['prompt_total'])}, completion "
        f"{dash(d3['tokens']['completion_total'])}; cost: "
        f"{d3['cost_usd']['note'].rstrip('.')}.",
        f"- D3 note: {d3['note']}",
        "",
        "SYNTHETIC caveat: attacks are ours, marker-stripped before any "
        "detector sees them, and short. Real-world attacks will be harder. "
        "See docs/method.md limits.",
        "",
    ]
    with open(os.path.join(out_dir, "results.md"), "w") as f:
        f.write("\n".join(lines))
    print(f"wrote {os.path.relpath(json_path, REPO)} and results/results.md")


if __name__ == "__main__":
    main()
