# 04 — Metrics and Comparative Results

Input: 21 cases, 21 labels traceable to local CAPEC Example_Instances, 12 reachable labels/cases, 9 unreachable. Numerators and denominators are explicit. Candidate coverage is reported separately from ranker metrics. Recall@k is case-level hit rate (at least one label in the first k); MRR/mean/median rank are over the 12 reachable cases only.

| Method | Coverage | Top-1 / all 21 | Top-1 / reachable 12 | Recall@3 | Recall@5 | MRR / reachable | Mean rank / reachable | Median rank |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Flask TF-IDF | 12/21 (57.14%) | 9/21 (42.86%) | 9/12 (75.00%) | 12/21 (57.14%) | 12/21 (57.14%) | 0.8750 | 1.25 | 1 |
| FastAPI TF-IDF | 12/21 (57.14%) | 7/21 (33.33%) | 7/12 (58.33%) | 12/21 (57.14%) | 12/21 (57.14%) | 0.7778 | 1.50 | 1 |
| Direct relation baseline | 12/21 (57.14%) | 4/21 (19.05%) | 4/12 (33.33%) | 8/21 (38.10%) | 11/21 (52.38%) | 0.5486 | 3.08 | 2 |
| Unified TF-IDF | 12/21 (57.14%) | 9/21 (42.86%) | 9/12 (75.00%) | 12/21 (57.14%) | 12/21 (57.14%) | 0.8750 | 1.25 | 1 |

Machine-readable rows are in `results-verified/ranking-results.csv`, `case-level-results.csv` and `coverage-analysis.csv`; complete precision of definitions and case rankings is in `results-verified/results.json`.

Interpretation: Flask and unified tie on these aggregate metrics; FastAPI is lower on Top-1/MRR but ties on Recall@3/5; direct-only ordering is weaker as a ranker, as expected from a no-similarity baseline. The benchmark is small and fixed and must not be used to select hyperparameters. Differences do not establish general superiority.

The 9/21 unreachable labels cannot be retrieved by any of the four rankers. Thus candidate coverage is a structural bottleneck and suppresses all-method all-case recall. Among reachable cases, lexical ranking still differs and has room for evaluation. Neither issue validates the semantic correctness of a CAPEC relation.
