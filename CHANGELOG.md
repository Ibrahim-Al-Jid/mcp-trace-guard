# Changelog

- 2026-11-28: repo skeleton and PLAN (no code, no results).

- 2026-11-28: related-work doc (docs/related-work.md) covering TraceAegis, Zavrak 2605.11053, TOUCAN, SKILL-INJECT, MalSkillBench, AgentDojo with numbers and refs.

- 2026-11-28: Phase 1 sandbox runner (MCP stdio client, strace side-effect collection, process backend; docker backend EXPERIMENTAL/untested). 7 pinned servers + toy; licences in DATA_LICENSES.md. Three real benign traces committed under traces/. Tests pass (3/3).

- 2026-11-28: Phase 2 dataset. attacks/proxy.py + 4 attack cases (poisoned description/output, rug-pull, localhost egress). scripts/generate_dataset.py produced 84 traces (24 benign / 60 malicious, 5 servers, 3 reps, 0 failures); labels audited by construction evidence; no non-local peers. docs/dataset.md. SYNTHETIC throughout.

- 2026-11-28: Phase 3 D1 rules + D2 sequence/content model with held-out-server evaluation (results/results.md, results/results_a4494f937eba.json). D1: P=1.0 R=0.5 FPR=0 (catches rug-pull + egress by design, blind to content attacks). D2: P=1.0 R=0.5 FPR=0 on 33 held-out traces; small-data limitation stated. D3 LLM judge: harness only, NOT RUN (needs user API key). Bootstrap CIs (2000 resamples).

- 2026-11-28: Phase 4 machine-readable per-server report (scripts/report_format.py -> results/server_report.json), sourced from traces + eval results.

- 2026-11-28: Phase 5 docs: docs/method.md (method, limits, reproduction). PLAN statuses updated.

- 2026-11-28: D3 prompt-build validation (scripts/d3_dry_run.py -> results/d3_prompt_build_f4b801ed8cd0.json). Builds the judge prompt for all 84 SYNTHETIC traces and records measured prompt sizes (min 2331 / median 9291.5 / max 14090 chars). No model called, no detection result; D3 stays NOT RUN until a user API key exists.
