# 09 — Decision Matrix and Ranking Policy Verdict

## Decision

**UNDECIDED for canonical ranking algorithm.** Evidence supports a shared service boundary and deterministic, provenance-rich result contract, but does not support declaring one scoring method canonical.

| Criterion | Flask TF-IDF | FastAPI TF-IDF | Direct relation | Unified TF-IDF |
|---|---|---|---|---|
| Evidence quality | Existing runtime, reproduced; small fixed evaluation | Existing runtime, reproduced; small fixed evaluation | Direct membership is explainable; ordering has no relevance evidence | Evaluation-only; deterministic, no independent validation advantage |
| Top-1 (21) | 9/21 | 7/21 | 4/21 | 9/21 |
| Recall@5 (21) | 12/21 | 12/21 | 11/21 | 12/21 |
| Candidate coverage | 12/21 | 12/21 | 12/21 | 12/21 |
| Determinism | Pass in tested environment | Pass in tested environment | Pass; all scores tied by design | Pass in tested environment |
| Explainability | Lexical score; global vocabulary | Lexical score; candidate-local name boost | Relation is explainable; rank is arbitrary stable order | Explicit unified text policy; lexical score |
| Provenance | Existing selector; output provenance incomplete | Existing selector; output provenance incomplete | Relation provenance can be preserved | Evaluation config is explicit; not runtime-integrated |
| Cross-API consistency | Not shared today | Not shared today | Can share candidate layer | Designed to unify, not proven preferable |
| Maintenance/runtime cost | Low current cost | Duplicated ranking logic | Low compute | Migration cost unmeasured |

No weighted score was computed because there is no stakeholder-derived weighting and the evaluation has only 21 cases. Flask and unified tie on aggregate metrics. FastAPI is lower on Top-1/MRR in this sample, but that is not evidence of general superiority. The fixed evaluation set must not be used to tune or select hyperparameters.

## Why no canonical selection yet

- No development split or independent human-reviewed labels.
- Candidate coverage is 12/21; 9 labels are unreachable before ranking.
- Labels are source-traceable but illustrative/non-exhaustive; six queries overlap CAPEC name phrases.
- Unified TF-IDF is not evaluated on held-out data and cannot be selected from its test-set tie.
- No Deprecated/Obsolete candidates or labels occur in this sample.

Before selecting a ranker, build a versioned development set with independently reviewed CVE→CAPEC relevance, preserve unreachable labels for candidate-generation evaluation, pre-register ranking choices, then evaluate once on a held-out set. C.4 may implement shared candidate resolution, provenance and a configurable ranking interface, but should preserve existing ranking under explicit method identifiers until that validation exists.
