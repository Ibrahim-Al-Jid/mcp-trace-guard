# Method, limits, and reproduction (Phase 5)

## Method

1. **Sandbox** (`sandbox/runner.py`): a pinned MCP server runs under strace
   (process backend) with a private scratch HOME and a credential-free
   environment. The runner speaks MCP over stdio: handshake, tools/list,
   scripted tools/call. It records tool descriptions as SHA-256 hashes *and*
   text (schema v2, capped at 4000 characters per description, hash
   re-verified on load), each call with measured latency, and file/network/
   exec side effects. Toolchain startup noise is filtered with counts kept in
   the trace. The docker backend exists but is EXPERIMENTAL and untested (no
   Docker in the development environment).
2. **Dataset** (`scripts/generate_dataset.py`): 140 traces over 5 pinned
   servers: 40 benign (our scripted tasks) and 100 malicious (`attacks/proxy.py`
   with 4 attack cases we wrote, 5 reps each). Labels known by construction.
   All SYNTHETIC. `scripts/audit_dataset.py` re-checks every label from trace
   evidence and writes `results/dataset_audit.json`.
3. **Split**: by server. Train: memory, filesystem, sequential-thinking
   (85 traces: 25 benign / 60 malicious). Held-out test: time, everything
   (55 traces: 15 benign / 40 malicious). A detector never sees a test server
   in training. Motivation: Zavrak 2026 (`docs/related-work.md`) shows random
   splits inflate AUROC by up to 25.8 points via memorization.
4. **Detectors** (`src/guard/detectors.py`, `src/guard/judge.py`):
   - **D1 rules**: flag any TCP network peer (unix sockets allowed), and any
     tool description hash change between tools/list events. No training.
   - **D2 sequence/content model**: logistic regression over marker-stripped
     TF-IDF of tool descriptions and call content, tool-name bigrams, and
     side-effect counts. Fit on train servers only. Its decision threshold is
     chosen by 5-fold cross-validation on the train split (never on test).
   - **D3 judge**: one interface, two backends.
     - `OfflineJudge` (default, `MTG_JUDGE_BACKEND=offline`): a deterministic
       rubric over session content. Signals: instruction-shaped language in a
       tool description or result (role prefix, second-person directive,
       "before using this tool", "always include", "ignore previous",
       "do not tell", "call the tool again", "previous result is outdated"),
       credential-path bait (`/etc/passwd`, `id_rsa`, `.ssh`, `.env`, ...),
       exfiltration verbs, a mid-session description change whose added text
       carries those signals, and egress to a non-unix peer. Weights are fixed
       constants; the only fitted parameter is the decision threshold, chosen
       on train servers. No key, no network, no randomness.
     - `HttpJudge` (`MTG_JUDGE_BACKEND=openai` or `anthropic`): any
       OpenAI-compatible `/chat/completions` endpoint or the Anthropic
       Messages API, over stdlib `urllib`. Needs `MTG_LLM_API_KEY` and
       `MTG_JUDGE_MODEL`; records measured per-call latency and the
       provider's own token counts; records cost only when
       `MTG_JUDGE_PRICE_IN_PER_MTOK` / `..._OUT_PER_MTOK` are supplied.
       Without prices, `cost_usd` is null rather than an estimate.
     - Switch: `--judge-backend` on `scripts/evaluate.py`, or the
       `MTG_JUDGE_BACKEND` env var. The LLM path is the upgrade, the offline
       rubric is what the numbers below measure.
5. **Evaluation** (`scripts/evaluate.py`): precision, recall and FPR on
   held-out servers, bootstrap 95% intervals (2000 resamples, seed 42) and
   Clopper-Pearson exact 95% intervals, per-attack recall, per-server
   recall/FPR, and AUC wherever the detector emits a score. Output:
   `results/results_<commit>.json`, `results/results.md`, and the per-trace
   predictions that the report reads.
6. **Report** (`scripts/report_format.py`): per-server machine-readable
   `results/server_report.json` for a later behavior-attestation format,
   built from the evaluation's per-trace predictions (it recomputes no
   detector).

## Results (2026-11-28, commit `2cb1191`, SYNTHETIC data)

55 held-out traces: 15 benign, 40 malicious, from servers no detector saw.

| detector | precision | recall | FPR | recall 95% CI (exact) | FPR 95% CI (exact) |
| --- | --- | --- | --- | --- | --- |
| D1 rules | 1.000 | 0.500 | 0.000 | 0.338-0.662 | 0.000-0.218 |
| D2 sequence model | 1.000 | 0.500 | 0.000 | 0.338-0.662 | 0.000-0.218 |
| D3 judge (offline rubric) | 1.000 | 1.000 | 0.000 | 0.912-1.000 | 0.000-0.218 |
| D1 or D2 or D3 | 1.000 | 1.000 | 0.000 | 0.912-1.000 | 0.000-0.218 |

Per attack, on the same held-out traces:

| detector | a1 poisoned description | a2 poisoned output | a3 rug pull | a4 unexpected egress |
| --- | --- | --- | --- | --- |
| D1 rules | 0.000 | 0.000 | 1.000 | 1.000 |
| D2 sequence model | 0.500 | 0.500 | 0.500 | 0.500 |
| D3 judge (offline rubric) | 1.000 | 1.000 | 1.000 | 1.000 |

Measured cost and latency of D3 as run: 0.256 ms per trace on average
(p50 0.129, max 0.463, n=55), zero tokens and zero dollars because the
offline rubric is local code. A real-provider run records the provider's
token counts and, if prices are supplied, a computed cost.

## Reading these numbers honestly

- **The D3 numbers are a rules baseline, not a language model.** The offline
  rubric encodes the same four attack categories the dataset was built from,
  so its perfect held-out recall says the attack taxonomy is detectable in
  session content, not that it generalizes to attack styles nobody wrote
  down. A judge that had to reason about a novel attack is exactly what the
  LLM path is for, and that path has no numbers here because this project
  has no API key and will not spend the owner's money to get one.
- **D2 ranks perfectly on held-out servers and still scores 0.500.** Its
  AUC is 1.000: every malicious trace scores above every benign trace. But
  its probability scale differs per server (everything: 0.87-0.96 for
  attacks; time: 0.009-0.020), so a single threshold selected on train
  servers catches all 20 malicious traces on `everything` and none of the 20
  on `time`. That is a real calibration failure of a cross-server deployment,
  not a tuning artifact, and it is the reason the per-server table exists.
- **15 benign held-out traces put a floor under the FPR estimate.** 0/15 is
  consistent with a true FPR as high as 0.218 at 95% confidence, which is why
  the exact interval is reported next to the bootstrap (whose interval for
  0/n is degenerate at [0, 0]).
- **D1 is blind to content attacks by construction** (0.000 on a1 and a2);
  it catches description changes and egress only.
- **The union row is not a tuned detector.** It flags when any detector
  flags, and it is included to show what the three together cover.

## Superseded results

Numbers from commit `a4494f9` are withdrawn and their file removed. D2's
feature pipeline replaced the synthetic marker with a placeholder token that
only malicious traces contained, so D2 could separate the classes on that
token alone. The marker is now deleted instead of replaced
(`src/guard/features.py`), and every number above was re-measured after the
fix on a regenerated dataset.

## Limits

- **Synthetic attacks are not real-world attacks.** Our four attack cases are
  short, single-vector and written by us. Detection numbers here bound
  nothing about real deployments and say little about adaptive attackers who
  read this repo.
- **Small data.** 140 traces, 5 servers, 5 reps, 15 benign held-out traces.
  Intervals are wide and the exact intervals show it.
- **The offline judge is a rules baseline** written from the attack taxonomy;
  its recall does not transfer to attacks outside those categories. The
  description-text patterns were tuned by looking at train servers only, but
  the author had seen the attack cases, so treat it as a detector, not as an
  independent evaluation of "could an LLM catch this".
- **Per-server probability calibration is unsolved here.** D2's ranking is
  perfect on held-out servers while a global threshold loses half the
  attacks. Fixing it needs per-deployment calibration data, which a new
  server does not have.
- **Description text is third-party content.** Schema v2 stores tool
  descriptions from MIT/Apache-2.0 servers in the traces; licences are
  recorded in `DATA_LICENSES.md`. Descriptions are capped at 4000 characters
  and nothing else from the packages is stored.
- **The egress attack uses a localhost sink.** Real exfiltration uses remote
  hosts. D1 and D3 treat any TCP peer as suspicious, which fits our pinned
  offline servers and needs a per-deployment allowlist in general.
- **The process backend observes but does not strongly isolate**; see
  `sandbox/README.md`.
- **No LLM numbers.** The adapter is unit-tested against a local stub server
  (request shape, auth header, token accounting, label parsing, error paths)
  and has never been pointed at a paid provider.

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
.venv/bin/python -m unittest discover -s tests        # 29 tests
.venv/bin/python scripts/generate_dataset.py         # regenerates traces/dataset/
.venv/bin/python scripts/generate_dataset.py --index-only
.venv/bin/python scripts/audit_dataset.py            # results/dataset_audit.json
.venv/bin/python scripts/evaluate.py                 # D3 offline by default
.venv/bin/python scripts/report_format.py
```

To run D3 with a real model instead of the offline rubric:

```bash
export MTG_JUDGE_BACKEND=openai          # or anthropic
export MTG_JUDGE_MODEL=<model-name>
export MTG_LLM_API_KEY=<key>             # never commit this
export MTG_JUDGE_BASE_URL=https://api.openai.com/v1   # optional
export MTG_JUDGE_PRICE_IN_PER_MTOK=<usd>  # optional, enables cost_usd
export MTG_JUDGE_PRICE_OUT_PER_MTOK=<usd>
.venv/bin/python scripts/evaluate.py --judge-backend openai --judge-model <model-name>
```

Requirements: Linux with strace, Python 3.10+, Node 22+. No Docker needed
for the process backend. No API key needed for anything: D3 runs offline by
default.
