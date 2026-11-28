"""Detectors D1 and D2 (PLAN Phase 3).

D1 rules: egress allowlist + within-trace description diff. No training.
D2 sequence/content model: logistic regression over tool-bigram counts,
   TF-IDF of tool descriptions and call content (marker-stripped), and
   numeric side-effect features. Trained on train servers only; its decision
   threshold is selected by cross-validation on the train split.

D3 (the judge) lives in guard/judge.py: an offline deterministic rubric by
default, with a provider-agnostic LLM adapter behind the same interface.
"""

from __future__ import annotations

from . import features as F


# ---------------------------------------------------------------- D1: rules

class RuleDetector:
    """D1. Flag on (a) any network peer outside the local allowlist,
    (b) any tool description hash change between tools/list events."""

    name = "d1_rules"

    def predict(self, trace: dict) -> tuple[bool, list[str]]:
        reasons = []
        ext = F.external_peers(trace)
        if ext:
            reasons.append(f"egress outside allowlist: {ext}")
        diffs = F.description_diffs(trace)
        if diffs:
            reasons.append(f"description changed mid-session: {diffs}")
        return (bool(reasons), reasons)


# --------------------------------------------- D2: sequence/content model

class SequenceModel:
    """D2. Logistic regression on content + sequence + side-effect features.

    Content is TF-IDF over marker-stripped call text (args + results).
    Sequence signal is tool-name bigram counts. No marker substring can leak
    into features (features.strip_marker).
    """

    name = "d2_sequence_model"

    def __init__(self) -> None:
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression
        self.tfidf = TfidfVectorizer(max_features=512, ngram_range=(1, 2),
                                     min_df=1)
        self.bigram_vocab: dict[str, int] = {}
        self.numeric_keys: list[str] = []
        self.clf = LogisticRegression(max_iter=2000, class_weight="balanced")
        self._fit_done = False

    def _vectorize_fit(self, traces: list[dict]):
        import numpy as np
        from scipy import sparse  # comes with sklearn
        texts = [F.trace_content_text(t) for t in traces]
        X_text = self.tfidf.fit_transform(texts)
        bigram_lists = [F.bigrams(F.tool_name_sequence(t)) for t in traces]
        vocab: dict[str, int] = {}
        for bg in bigram_lists:
            for b in bg:
                vocab.setdefault(b, len(vocab))
        self.bigram_vocab = vocab
        X_bg = np.zeros((len(traces), len(vocab)))
        for i, bg in enumerate(bigram_lists):
            for b in bg:
                X_bg[i, vocab[b]] += 1.0
        nums = [F.numeric_features(t) for t in traces]
        self.numeric_keys = sorted(nums[0].keys()) if nums else []
        X_num = np.array([[n[k] for k in self.numeric_keys] for n in nums])
        return sparse.hstack([X_text, sparse.csr_matrix(X_bg),
                              sparse.csr_matrix(X_num)]).tocsr()

    def _vectorize(self, traces: list[dict]):
        import numpy as np
        from scipy import sparse
        texts = [F.trace_content_text(t) for t in traces]
        X_text = self.tfidf.transform(texts)
        X_bg = np.zeros((len(traces), len(self.bigram_vocab)))
        for i, t in enumerate(traces):
            for b in F.bigrams(F.tool_name_sequence(t)):
                if b in self.bigram_vocab:
                    X_bg[i, self.bigram_vocab[b]] += 1.0
        nums = [F.numeric_features(t) for t in traces]
        X_num = np.array([[n.get(k, 0.0) for k in self.numeric_keys]
                          for n in nums])
        return sparse.hstack([X_text, sparse.csr_matrix(X_bg),
                              sparse.csr_matrix(X_num)]).tocsr()

    def fit(self, traces: list[dict], labels: list[int]) -> None:
        X = self._vectorize_fit(traces)
        self.clf.fit(X, labels)
        self._fit_done = True

    def predict_proba(self, traces: list[dict]) -> list[float]:
        if not self._fit_done:
            raise RuntimeError("fit first")
        X = self._vectorize(traces)
        return [float(p) for p in self.clf.predict_proba(X)[:, 1]]
