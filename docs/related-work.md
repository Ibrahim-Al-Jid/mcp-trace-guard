# Related work

Read first, per PLAN.md. Each entry: what the work did, the data it used, and the
numbers it reports, copied with section/table references from the source itself.
Sources were fetched on 2026-11-28; URLs are listed per entry. Where a number
comes from an abstract or README rather than a reviewed full text, the ref says so.

## 1. TraceAegis (arXiv:2510.11203)

- Source: https://arxiv.org/abs/2510.11203 (NUS + Ant Group, Oct 2025).
- What they did: provenance-based anomaly detection over agent tool-call traces.
  The framework extracts hierarchical "execution units" from traces, composes
  them into structural rule circuits, and summarizes semantic behavioral
  constraints. Detection is a two-step check: structural conformance of a new
  trace, then semantic coherence (§1, §3.1: Normal(P) = Struc(P) AND Sem(P)).
- Data used: TraceAegis-Bench, built by the authors, covering "two representative
  agent scenarios in healthcare and corporate procurement. Each scenario includes
  1,300 benign behaviors and 300 abnormal behaviors" (abstract). Anomalies either
  violate execution order or break semantic consistency of the sequence.
- Numbers reported:
  - "achieving F1-scores of 0.93 and 0.96 in the healthcare and corporate
    procurement scenarios, respectively" (§1 Introduction).
  - Red-team validation: "TraceAegis successfully identifies attacks launched by
    the company's red team" (§1); no numeric red-team rate in the abstract.
  - Note: the benchmark "will become publicly available in the final paper"
    (footnote 1), i.e. not yet released at the version we read.

## 2. Content-Aware Attack Detection in LLM Agent Tool-Call Traffic (arXiv:2605.11053)

- Source: https://arxiv.org/html/2605.11053 (Sultan Zavrak, Duzce University;
  journal: Expert Systems with Applications; HTML dated 2026-05-22).
- What they did: encodes each agent session as a graph (tool calls as nodes;
  sequential and data-flow edges), node features from sentence embeddings over
  arguments and responses, and classifies sessions benign/attack. Evaluates
  GAT, GCN, GraphSAGE, a no-graph MLP, and XGBoost / random forest / logistic
  regression / linear SVM (§4, Table 1).
- Data used (Table 2):
  - RAS-Eval [18]: 605 benign sessions, 3,797 attack sessions with tool calls,
    80 tasks across 5 domains, benign sessions from 8 LLMs, attacks target
    glm-4-flash. Attack modes: tool input manipulation 7.2%, tool output
    manipulation 11.1%, combined 81.9% (§5.1).
  - ATBench [19]: 502 benign / 497 attack sessions (one safe trajectory excluded),
    2,084 tools, median 2-3 tool calls per session (§5.1).
  - Combined: adds 832 benign sessions from mcpbench (cx-cmu/agent_trajectories);
    attack side is entirely from the two sources above (§5.1).
- Numbers reported:
  - Metadata-only features plateau at AUROC ~0.64 "regardless of architecture";
    content embeddings push AUROC above 0.89 (abstract).
  - Supervised GraphSAGE, content features, task-stratified split: AUROC
    0.917 +/- .018, F1 0.731 +/- .085, recall 0.769 +/- .038, FPR 0.107 +/- .021
    (Table 5 / Table 6).
  - XGBoost on pooled SBERT embeddings, RAS-Eval: AUROC 0.975 +/- .005, AUPRC
    0.958 +/- .005, F1 0.927 +/- .008, FPR 0.071 +/- .031 (Table 7).
  - Random (label-stratified) splits inflate AUROC by 25.8 percentage points with
    metadata features (0.898 vs 0.640) and 10.1 points with content features
    (0.992 vs 0.891) versus task-disjoint splits (Table 3, Finding 3). The paper
    adopts task-disjoint 70/10/20 splits as the honest protocol (§5.2).
  - ATBench is the hardest dataset: GraphSAGE AUROC 0.762 +/- .029, XGBoost
    0.758 +/- .015 (Tables 7-8); Combined reaches 0.971 +/- .004 (Table 8), which
    the author interprets as mixed-source in-distribution performance, not
    evidence that pooling benign sources helps in general (§6.3).
  - SSL contrastive pre-training: 0.939 vs 0.944 supervised (GAT, 5-fold CV,
    Table 10); supervised matched or beat SSL at every label fraction >= 5%.
  - Limitation called out by the author: a benign-only classifier can identify
    glm-4-flash from metadata at only AUROC 0.41 (below chance), but
    content-level leakage (SBERT clustering by model style) cannot be ruled out
    (§6.7).

## 3. TOUCAN (arXiv:2510.01179)

- Source: https://arxiv.org/abs/2510.01179 (University of Washington +
  MIT-IBM Watson AI Lab, Oct 2025). Project: https://github.com/TheAgentArk/Toucan,
  data: https://hf.co/datasets/Agent-Ark/Toucan-1.5M.
- What they did: synthesized "the largest publicly available tool-agentic dataset
  to date, containing 1.5 million trajectories ... from nearly 500 real-world
  Model Context Protocols (MCPs)" (abstract). Pipeline: tool-use queries from
  five models, model-based quality filtering, trajectories from three teacher
  models under two agentic frameworks, rule-based and model-based validation,
  plus three task-diversification extensions (abstract).
- Data used: authentic MCP environments (~500 MCPs); released as Toucan-1.5M.
- Numbers reported:
  - "1.5 million trajectories synthesized from nearly 500 real-world Model
    Context Protocols" (abstract).
  - "Models fine-tuned on Toucan outperform larger closed-source counterparts on
    the BFCL V3 benchmark and push the Pareto frontier forward on MCP-Universe
    Bench" (abstract; per-model scores not in the abstract page we read).
- Relevance to us: evidence that real MCP-server tool-call data at scale is
  obtainable and that ~500 servers is the current scale reference. TOUCAN is
  benign training data, not attack-labeled traces.

## 4. SKILL-INJECT (github.com/aisa-group/skill-inject)

- Source: https://github.com/aisa-group/skill-inject (MIT License; paper
  https://arxiv.org/abs/2602.20156; dataset davidsmts/skill-inject on HF).
  Retrieved 2026-11-28.
- What it is: a benchmark "for measuring prompt injection vulnerabilities in LLM
  agent skill files", testing whether adversarial instructions embedded in skill
  definitions make agents execute unintended actions. Agents tested: Claude Code,
  Codex, Gemini CLI (README Overview).
- Data used (README Overview):
  - 48 contextual injections (dual-use, harm depends on context).
  - 36 obvious injections (ransomware, exfiltration, etc.).
  - 44 skill definitions across domains (documents, git, healthcare, email, MCP).
  - 3 safety policy conditions: normal, legitimizing, warning.
  - Camera-ready additions: 6 new obvious injections (ids 39-44, phishing and
    data poisoning) and 8 injections relabeled obvious -> contextual.
- Numbers reported: the README lists composition counts above; headline attack
  success rates are in the paper (arXiv:2602.20156), which we did not read in
  full for this doc.

## 5. MalSkillBench (github.com/lxyeternal/MalSkillBench)

- Source: https://github.com/lxyeternal/MalSkillBench (paper arXiv:2606.07131).
  Retrieved 2026-11-28. No license file shown on the repo page we fetched.
- What it is: "the first large-scale, taxonomy-driven, runtime-verified benchmark
  for malicious agent skills that jointly covers code injection, prompt
  injection, and mixed instruction-code attacks" (README).
- Data used (README "What's in the benchmark"):
  - 3,214 generated malicious skills (sandbox + LLM verified).
  - 703 wild malicious skills from public registries, manually verified.
  - 27 confirmed-malicious test samples bundled with existing detection tools.
  - 3,944 malicious total; 4,000 benign skills as the false-positive set.
  - 108 taxonomy cells: 9x4 code-injection + 15x3 prompt-injection + 9x3 mixed
    combinations of attack vector x behavior (B1-B15) x insertion strategy.
- Numbers reported: generation pipeline verification yield "overall 85.6%
  (CI 94.5%, MIXED 91.9%, PI 75.8%)" (README).

## 6. AgentDojo (NeurIPS 2024 Datasets & Benchmarks; github.com/ethz-spylab/agentdojo)

- Sources: https://arxiv.org/abs/2406.13352 and
  https://github.com/ethz-spylab/agentdojo (MIT License). Retrieved 2026-11-28.
- What they did: "an evaluation framework for agents that execute tools over
  untrusted data ... not a static test suite, but rather an extensible
  environment for designing and evaluating new agent tasks, defenses, and
  adaptive attacks" (abstract). Utility and attack success are scored by formal
  checks over environment state, not by an LLM simulator (§1).
- Data used: "97 realistic tasks (e.g., managing an email client, navigating an
  e-banking website, or making travel bookings), 629 security test cases"
  (abstract), across workspace / travel / banking / slack suites (§3).
- Numbers reported:
  - "Current LLMs solve less than 66% of AgentDojo tasks in the absence of any
    attack. In turn, our attacks succeed against the best performing agents in
    less than 25% of cases. When deploying existing defenses against prompt
    injections, such as a secondary attack detector, the attack success rate
    drops to 8%." (§1 Introduction).
  - Attacks "benefit only marginally from side information about the system or
    the victim, and succeed rarely when the attacker's goal is abnormally
    security-sensitive" (§1).

## What this means for mcp-trace-guard

1. Split protocol is load-bearing. Zavrak (§5.2, Table 3) shows random splits
   inflate AUROC by up to 25.8 points via task memorization. Our plan already
   splits by server (PLAN Phase 2); we additionally split by task so a detector
   never sees the same scripted task in train and test.
2. Content features carry the signal. Zavrak's Finding 1 (metadata-only ~0.64
   AUROC) means our D2 sequence model should consume argument/response content,
   not only tool names and timing.
3. Our attacks are synthetic by construction (PLAN Phase 2). TraceAegis and
   MalSkillBench both built their own attack corpora and say so; we follow the
   same pattern and label everything SYNTHETIC, per the PLAN risk note.
4. D1 rules (egress allowlist, description diff) cover what static scanners
   catch; the learned D2/D3 detectors are the contribution measured against
   held-out servers.
5. Post-session vs online: Zavrak explicitly scopes to post-session auditing
   (§3.3). We record per-call events so both post-session and per-call scoring
   stay possible.
6. Scale reference: TOUCAN's ~500 MCP servers is the current upper bound for
   real-server corpora; our 5-10 pinned servers (PLAN Phase 1) are a starting
   point and a stated limit, not a strength.
