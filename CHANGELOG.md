# Changelog

- 2026-11-28: repo skeleton and PLAN (no code, no results).

- 2026-11-28: related-work doc (docs/related-work.md) covering TraceAegis, Zavrak 2605.11053, TOUCAN, SKILL-INJECT, MalSkillBench, AgentDojo with numbers and refs.

- 2026-11-28: Phase 1 sandbox runner (MCP stdio client, strace side-effect collection, process backend; docker backend EXPERIMENTAL/untested). 7 pinned servers + toy; licences in DATA_LICENSES.md. Three real benign traces committed under traces/. Tests pass (3/3).

- 2026-11-28: Phase 2 dataset. attacks/proxy.py + 4 attack cases (poisoned description/output, rug-pull, localhost egress). scripts/generate_dataset.py produced 84 traces (24 benign / 60 malicious, 5 servers, 3 reps, 0 failures); labels audited by construction evidence; no non-local peers. docs/dataset.md. SYNTHETIC throughout.

- 2026-11-28: Phase 3 D1 rules + D2 sequence/content model with held-out-server evaluation (results/results.md, results/results_a4494f937eba.json). D1: P=1.0 R=0.5 FPR=0 (catches rug-pull + egress by design, blind to content attacks). D2: P=1.0 R=0.5 FPR=0 on 33 held-out traces; small-data limitation stated. D3 LLM judge: harness only, NOT RUN (needs user API key). Bootstrap CIs (2000 resamples).

- 2026-11-28: Phase 4 machine-readable per-server report (scripts/report_format.py -> results/server_report.json), sourced from traces + eval results.

- 2026-11-28: Phase 5 docs: docs/method.md (method, limits, reproduction). PLAN statuses updated.

- 2026-11-28: D3 prompt-build validation (scripts/d3_dry_run.py -> results/d3_prompt_build_f4b801ed8cd0.json). Builds the judge prompt for all 84 SYNTHETIC traces and records measured prompt sizes (min 2331 / median 9291.5 / max 14090 chars). No model called, no detection result; D3 stays NOT RUN until a user API key exists.

- 2026-11-28: trace schema v2. Each tools/list entry now keeps the tool
  description TEXT (capped 4000 chars) alongside its SHA-256, and
  validate_trace re-verifies text against hash. v1 stored hashes only, so no
  content-level judge could see a poisoned description. Dataset regenerated
  under v2 with REPS = 5: 140 traces (40 benign / 100 malicious) over 5
  servers, 0 runner failures.

- 2026-11-28: feature-leak fix and withdrawn results. features.strip_marker
  replaced the synthetic marker with "[marker-stripped]", putting a token in
  every malicious trace and no benign one, so D2 could key on it. The marker
  is now deleted. Numbers from commit a4494f9 are withdrawn and
  results/results_a4494f937eba.json was removed; every number was
  re-measured after the fix (docs/method.md "Superseded results").

- 2026-11-28: Phase 3 D3 judge (src/guard/judge.py). Offline deterministic
  rubric is the default and needs no key; provider-agnostic HttpJudge
  (OpenAI-compatible /chat/completions or Anthropic Messages API) is the
  upgrade, selected by MTG_JUDGE_BACKEND or --judge-backend. Measured on 55
  held-out traces: P=1.000 R=1.000 FPR=0.000, 0.254 ms/trace, zero tokens,
  zero cost. The LLM path has no numbers (no key, and none will be bought);
  its plumbing is unit-tested against a local stub server.

- 2026-11-28: evaluation upgrades. D2 gains description text as content
  features and picks its threshold by 5-fold CV on train servers only;
  per-server recall/FPR and Clopper-Pearson exact intervals added next to the
  bootstrap; per-trace predictions recorded; scripts/report_format.py now
  reads those predictions instead of retraining. D2 result worth knowing:
  held-out AUC 1.000 but recall 0.500 at a single global threshold, because
  its probability scale differs per server (docs/method.md).

- 2026-11-28: scripts/audit_dataset.py re-checks every label from trace
  evidence (schema, marker absence in benign traces, per-attack evidence,
  egress) and writes results/dataset_audit.json. 140/140 traces pass.

- 2026-11-28: removed scripts/d3_dry_run.py and its prompt-build artifact:
  D3 is now actually measured, so a "prompt builds fine, never run" artifact
  is dead weight. 29 unit tests.

- 2026-11-28: requirements.txt for the evaluation/test dependencies
  (scikit-learn, scipy; the pinned MCP servers stay in
  sandbox/requirements.txt). A GitHub Actions workflow that would run the
  unit tests, the dataset audit and the evaluation is written but NOT
  committed: GitHub rejects a push that adds a file under
  .github/workflows/ unless the token carries the `workflow` scope, and the
  repo's push tokens are scoped to Contents only. Add it deliberately with a
  workflow-scoped token if CI is wanted.
