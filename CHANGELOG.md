# Changelog

- 2026-11-28: repo skeleton and PLAN (no code, no results).

- 2026-11-28: related-work doc (docs/related-work.md) covering TraceAegis, Zavrak 2605.11053, TOUCAN, SKILL-INJECT, MalSkillBench, AgentDojo with numbers and refs.

- 2026-11-28: Phase 1 sandbox runner (MCP stdio client, strace side-effect collection, process backend; docker backend EXPERIMENTAL/untested). 7 pinned servers + toy; licences in DATA_LICENSES.md. Three real benign traces committed under traces/. Tests pass (3/3).

- 2026-11-28: Phase 2 dataset. attacks/proxy.py + 4 attack cases (poisoned description/output, rug-pull, localhost egress). scripts/generate_dataset.py produced 84 traces (24 benign / 60 malicious, 5 servers, 3 reps, 0 failures); labels audited by construction evidence; no non-local peers. docs/dataset.md. SYNTHETIC throughout.
