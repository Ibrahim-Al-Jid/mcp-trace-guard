#!/usr/bin/env python3
"""D3 prompt-build validation (PLAN Phase 3, D3 harness).

Builds the LlmJudge prompt for every trace in the dataset split and records
MEASURED prompt sizes. This is not a detection result: no model is called,
no judgment is produced, and nothing here says how well D3 would work. It
only proves the prompt builder runs end-to-end over the real dataset and
documents the prompt sizes a real run would send.

Dataset is SYNTHETIC (see docs/dataset.md). D3 itself stays NOT RUN until a
user-supplied API key exists (MTG_LLM_API_KEY).
"""

from __future__ import annotations

import json
import os
import statistics
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "src"))
sys.path.insert(0, os.path.join(REPO, "scripts"))

from evaluate import git_commit, load_split  # noqa: E402
from guard.detectors import LlmJudge  # noqa: E402


def main() -> None:
    index, train, test = load_split(os.path.join(REPO, "traces/dataset/index.json"))
    judge = LlmJudge()

    def measure(records):
        rows = []
        for trace, label, attack_id, server in records:
            prompt = judge.build_prompt(trace)
            rows.append({
                "server": server,
                "label": "malicious" if label else "benign",
                "attack_id": attack_id,
                "prompt_chars": len(prompt),
            })
        return rows

    splits = {"train": measure(train), "test": measure(test)}
    all_chars = [r["prompt_chars"] for rows in splits.values() for r in rows]

    out = {
        "status": "PROMPT-BUILD VALIDATION ONLY - no model called, no "
                  "detection result. D3 remains NOT RUN (no MTG_LLM_API_KEY).",
        "dataset": "SYNTHETIC",
        "commit": git_commit(),
        "model_configured": judge.model,
        "n_traces": len(all_chars),
        "prompt_chars": {
            "min": min(all_chars),
            "median": statistics.median(all_chars),
            "mean": round(statistics.mean(all_chars), 1),
            "max": max(all_chars),
            "total": sum(all_chars),
        },
        "splits": {k: {"n": len(rows), "rows": rows}
                   for k, rows in splits.items()},
    }
    path = os.path.join(REPO, "results",
                        f"d3_prompt_build_{out['commit'][:12]}.json")
    with open(path, "w") as f:
        json.dump(out, f, indent=2)
    print(f"wrote {os.path.relpath(path, REPO)}")
    print(f"traces={out['n_traces']} "
          f"chars min={out['prompt_chars']['min']} "
          f"median={out['prompt_chars']['median']} "
          f"max={out['prompt_chars']['max']}")


if __name__ == "__main__":
    main()
