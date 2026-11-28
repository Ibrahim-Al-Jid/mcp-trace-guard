# mcp-trace-guard

Learned anomaly detection on MCP tool-call traces, built on a sandbox that runs MCP servers and records what they actually do.

**Status: complete. Three detectors measured on held-out servers in [results/results.md](results/results.md) (SYNTHETIC data). D3 is a judge that runs offline with no API key by default, with a provider-agnostic LLM adapter as the upgrade path.** See [PLAN.md](PLAN.md).

## Why
Agents can be steered by poisoned tool descriptions and responses. Static scanners such as Snyk agent-scan inspect configs and descriptions (https://github.com/snyk/agent-scan/). Learned monitoring of MCP tool-call traffic is described as underexplored in recent work (https://arxiv.org/html/2605.11053). This repo builds a labeled trace dataset and compares detectors honestly.

## What is measured

55 held-out traces from two servers no detector ever saw (SYNTHETIC attacks):

| detector | precision | recall | FPR |
| --- | --- | --- | --- |
| D1 rules (egress allowlist, description hash diff) | 1.000 | 0.500 | 0.000 |
| D2 sequence/content model | 1.000 | 0.500 | 0.000 |
| D3 judge (offline rubric, no key) | 1.000 | 1.000 | 0.000 |
| D1 or D2 or D3 | 1.000 | 1.000 | 0.000 |

Read [docs/method.md](docs/method.md) before quoting these: the offline judge encodes the same attack taxonomy the dataset was built from, and D2 ranks perfectly on held-out servers (AUC 1.000) while a single global threshold loses half the attacks. Both caveats are explained there with the per-server numbers.

## The D3 judge

`src/guard/judge.py` exposes one interface with two backends and one switch:

- **Offline (default, no key, no network):** a deterministic rubric over session content. Instruction-shaped language in a tool description or result, credential-path bait, exfiltration verbs, a mid-session description change that adds such content, and egress outside the allowlist. Fixed weights, threshold chosen on train servers. It is a rules baseline, not a language model.
- **LLM (upgrade):** any OpenAI-compatible `/chat/completions` endpoint or the Anthropic Messages API, via `MTG_JUDGE_BACKEND=openai|anthropic` plus `MTG_LLM_API_KEY` and `MTG_JUDGE_MODEL`. Records measured latency and the provider's token counts, and computes cost only when you supply per-MTok prices.

The repo has no API key and the numbers above come from the offline backend. The LLM adapter is unit-tested against a local stub server, never against a paid provider.

## Docs

- [docs/method.md](docs/method.md) - method, results, limits, reproduction
- [docs/related-work.md](docs/related-work.md) - sourced numbers from prior work
- [docs/dataset.md](docs/dataset.md) - dataset construction, schema v2, label audit
- [results/results.md](results/results.md) - held-out-server detection numbers
- [results/server_report.json](results/server_report.json) - machine-readable per-server report
- [results/dataset_audit.json](results/dataset_audit.json) - label-integrity audit

## Quick start

    python3 -m venv .venv && .venv/bin/pip install -r sandbox/requirements.txt
    .venv/bin/pip install scikit-learn
    python3 -m unittest discover -s tests      # 29 tests
    .venv/bin/python scripts/audit_dataset.py  # label audit over committed traces
    .venv/bin/python scripts/evaluate.py       # D3 runs offline; no key needed
    # then see sandbox/README.md for running pinned servers

## Layout
    sandbox/         container runner that records tool calls, file and network access
    traces/          generated trace manifests (not raw third-party code)
    src/guard/       features, detectors (D1 rules, D2 model), judge (D3), schema
    attacks/         injection cases we write ourselves (benign and malicious)
    scripts/         dataset generator, audit, evaluation, per-server report
    docs/
    tests/

## Safety
Attack cases are written by us and run only inside the sandbox against servers we run locally. No real third-party service is attacked, and no API keys or credentials are needed or stored.
