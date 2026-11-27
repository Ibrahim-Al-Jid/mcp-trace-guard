# Method, limits, and reproduction (Phase 5)

## Method

1. **Sandbox** (sandbox/runner.py): a pinned MCP server runs under strace
   (process backend) with a private scratch HOME and a credential-free
   environment. The runner speaks MCP over stdio: handshake, tools/list,
   scripted tools/call. It records tool descriptions and schemas as SHA-256
   hashes, each call with measured latency, and file/network/exec side
   effects. Toolchain startup noise is filtered with counts kept in the
   trace. The docker backend exists but is EXPERIMENTAL and untested (no
   Docker in the development environment).
2. **Dataset** (scripts/generate_dataset.py): 84 traces over 5 pinned
   servers: 24 benign (our scripted tasks), 60 malicious (attacks/proxy.py
   with 4 attack cases we wrote). Labels known by construction. All SYNTHETIC.
   Label integrity audited; no non-local network peers anywhere.
3. **Split**: by server. Train: memory, filesystem, sequential-thinking.
   Held-out test: time, everything. A detector never sees a test server in
   training. Motivation: Zavrak 2026 (docs/related-work.md) shows random
   splits inflate AUROC by up to 25.8 points via memorization.
4. **Detectors** (src/guard/detectors.py):
   - D1 rules: flag any TCP network peer (unix sockets allowed), and any
     tool description hash change between tools/list events. No training.
   - D2 sequence/content model: logistic regression over marker-stripped
     TF-IDF of call content + tool-name bigrams + side-effect counts.
     Trained on train servers only.
   - D3 LLM judge: harness only. NOT RUN - needs a user-supplied API key
     (MTG_LLM_API_KEY); cost/latency ledger requires a real provider.
     Prompt builder validated over all 84 traces (scripts/d3_dry_run.py,
     results/d3_prompt_build_*.json; measured prompt sizes, no model call).
5. **Evaluation** (scripts/evaluate.py): precision, recall, FPR on held-out
   servers, bootstrap 95% intervals (2000 resamples, seed 42), per-attack
   recall. Output: results/results_<commit>.json + results/results.md.
6. **Report** (scripts/report_format.py): per-server machine-readable
   results/server_report.json for a later behavior-attestation format.

## Results (2026-11-28, commit a4494f9, SYNTHETIC data)

| detector | precision | recall | FPR | notes |
| --- | --- | --- | --- | --- |
| d1_rules | 1.000 | 0.500 | 0.000 | catches rug-pull + egress by design; blind to content attacks |
| d2_sequence_model | 1.000 | 0.500 | 0.000 | small train set; see limits |
| d3_llm_judge | not run | | | needs API key |

## Limits

- **Synthetic attacks are not real-world attacks.** Our four attack cases are
  short, single-vector, and written by us. Detection numbers here are an
  upper bound on real-world performance and say little about adaptive
  attackers.
- Marker-stripping (the `[mtg-injection]` substring is removed before
  featurization) prevents the trivial cheat, but synthetic payloads may still
  be stylistically easier than real injections.
- Small data: 84 traces, 5 servers, 2 benign task scripts for some servers,
  3 reps. Bootstrap intervals are correspondingly wide.
- D2's uniform 0.5 per-attack recall on held-out servers vs. 12/12 flagged
  on train servers is consistent with memorization plus a weak content
  signal; TF-IDF is a stand-in for the sentence embeddings that
  docs/related-work.md identifies as the real signal carrier.
- The egress attack uses a localhost sink; real exfiltration uses remote
  hosts. D1's rule treats any TCP peer as suspicious, which fits our pinned
  offline servers but needs a per-deployment allowlist in general.
- Process backend observes but does not strongly isolate; see
  sandbox/README.md.
- D3 LLM judge has no numbers until an API key is supplied.

## Reproduction

```bash
git checkout <commit>
python3 -m venv .venv && .venv/bin/pip install -r sandbox/requirements.txt
.venv/bin/pip install scikit-learn
npm install -g --prefix ~/.local \
  @modelcontextprotocol/server-everything@2.4.0 \
  @modelcontextprotocol/server-memory@2.2.2 \
  @modelcontextprotocol/server-filesystem@2.4.1 \
  @modelcontextprotocol/server-sequential-thinking@2.2.0
python3 -m unittest discover -s tests           # 9 tests
.venv/bin/python scripts/generate_dataset.py    # regenerates traces/dataset/
.venv/bin/python scripts/generate_dataset.py --index-only
.venv/bin/python scripts/evaluate.py            # rewrites results/
.venv/bin/python scripts/report_format.py
```

Requirements: Linux with strace, Python 3.10+, Node 22+. No Docker needed
for the process backend. No API keys needed for anything except D3.
