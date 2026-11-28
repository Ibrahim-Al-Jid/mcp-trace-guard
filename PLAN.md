# PLAN: mcp-trace-guard

Status legend: TODO / DOING / DONE. All phases DONE (2026-11-28).

## Related work to read first [DONE]
- TraceAegis (hierarchical behavioral anomaly detection): https://arxiv.org/abs/2510.11203
- Content-aware attack detection in MCP tool-call traffic: https://arxiv.org/html/2605.11053
- TOUCAN tool-agent data from ~500 MCP servers: https://arxiv.org/abs/2510.01179
- Skill-injection benchmarks: https://github.com/aisa-group/skill-inject , MalSkillBench https://github.com/lxyeternal/MalSkillBench , AgentDojo https://github.com/ethz-spylab/agentdojo
- Output: docs/related-work.md with what each paper did, data used, numbers they report (copied with page refs, not paraphrased loosely).

## Phase 1: Sandbox runner [DONE]
- Run an MCP server in a container with network and file access logging. Record tool list, descriptions (hashed), each call, and observed side effects.
- Pin a small set of open-source servers (start with 5 to 10, licences recorded).

## Phase 2: Trace dataset [DONE]
- Benign traces from scripted tasks. Malicious traces from our own injection cases (poisoned description, poisoned tool output, rug-pull description change, unexpected egress).
- Labels are known by construction (we wrote the attacks). Publish the generator, not copied third-party code.
- Split by server so detectors are tested on servers they never saw.

## Phase 3: Detectors [DONE]
- D1 rules (egress allowlist, description diff). D2 sequence/graph model on call traces. D3 judge with an offline deterministic backend (default, no key) and a provider-agnostic LLM adapter behind the same switch (cost and latency recorded when a provider is used).
- Report precision, recall, false-positive rate on held-out servers; bootstrap and exact intervals, per-attack and per-server breakdowns.

## Phase 4: Report format [DONE]
- Machine-readable per-server result that can later feed a behavior-attestation report.

## Phase 5: Docs [DONE]
- Method, limits (synthetic attacks are not real-world attacks), reproduction steps.

## Definition of done [DONE]
Dataset generator (`scripts/generate_dataset.py`, 140 traces, audited by
`scripts/audit_dataset.py`), three detectors (D1, D2, D3), held-out-server
results table (`results/results.md`), related-work doc
(`docs/related-work.md`), limits stated (`docs/method.md`).

## Risks
- Synthetic attacks overstate detection. Say so in README and results.
- Sandbox escapes: run only local, no real credentials mounted.

## Working rules
- Measured numbers only. Every number in this repo comes from a script in `src/` or `scripts/` and is stored under `results/` with the commit hash that produced it. Nothing is estimated or invented.
- Anything run on simulated or synthetic data is labeled "SIMULATION" or "SYNTHETIC" wherever it appears (tables, plots, README).
- Each phase ends with a docs update: PLAN status, CHANGELOG line, README steps checked against a clean checkout.
- No secrets, no raw personal data, no third-party data committed unless its licence is recorded in `DATA_LICENSES.md`.
