# mcp-trace-guard

Learned anomaly detection on MCP tool-call traces, built on a sandbox that runs MCP servers and records what they actually do.

**Status: Phase 3 in progress. First held-out-server detection numbers in [results/results.md](results/results.md) (SYNTHETIC data). D3 LLM judge not run (needs an API key).** See [PLAN.md](PLAN.md).

## Why
Agents can be steered by poisoned tool descriptions and responses. Static scanners such as Snyk agent-scan inspect configs and descriptions (https://github.com/snyk/agent-scan/). Learned monitoring of MCP tool-call traffic is described as underexplored in recent work (https://arxiv.org/html/2605.11053). This repo builds a labeled trace dataset and compares detectors honestly.

## Docs

- [docs/method.md](docs/method.md) - method, limits, reproduction steps
- [docs/related-work.md](docs/related-work.md) - sourced numbers from prior work
- [docs/dataset.md](docs/dataset.md) - dataset construction and label audit
- [results/results.md](results/results.md) - held-out-server detection numbers

## Quick start

    python3 -m venv .venv && .venv/bin/pip install -r sandbox/requirements.txt
    python3 -m unittest discover -s tests
    # then see sandbox/README.md for running pinned servers

## Layout
    sandbox/         container runner that records tool calls, file and network access
    traces/          generated trace manifests (not raw third-party code)
    src/guard/       features, detectors (rules, sequence model, LLM judge), evaluation
    attacks/         injection cases we write ourselves (benign and malicious)
    docs/
    tests/

## Safety
Attack cases are written by us and run only inside the sandbox against servers we run locally. No real third-party service is attacked.
