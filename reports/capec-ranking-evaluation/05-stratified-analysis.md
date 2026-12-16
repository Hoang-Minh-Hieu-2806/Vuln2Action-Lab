# 05 — Stratified Analysis

The only strata are predeclared candidate-count bands (1, 2–5, 6–20, >20), one vs multiple CWE inputs, and CAPEC label status. This set has no one-candidate cases. Metrics below use unified TF-IDF for descriptive analysis; the fixed 21 cases are not a tuning set.

| Stratum | Cases | Covered | Coverage | Top-1 | Recall@5 | Reachable MRR |
|---|---:|---:|---:|---:|---:|---:|
| 2–5 candidates | 11 | 7 | 7/11 (63.64%) | 5/11 | 7/11 | 0.8571 |
| 6–20 candidates | 6 | 5 | 5/6 (83.33%) | 4/6 | 5/6 | 0.9000 |
| >20 candidates | 4 | 0 | 0/4 | 0/4 | 0/4 | N/A |
| One CWE | 17 | 11 | 11/17 (64.71%) | 9/17 | 11/17 | 0.9091 |
| Multiple CWE | 4 | 1 | 1/4 (25.00%) | 0/4 | 1/4 | 0.5000 |
| Label Active/Draft (no Deprecated/Obsolete) | 21 | 12 | 12/21 (57.14%) | 9/21 | 12/21 | 0.8750 |

The four >20-candidate cases each have one label outside their pool. This small sample suggests the candidate relation closure deserves attention; it does not support a general causal claim about pool size. The multiple-CWE stratum has four cases only. No query-length strata were imposed because the set is too small and no justified threshold was pre-registered.

CAPEC status fields for benchmark labels: 6 Stable and 15 Draft. There are no Deprecated/Obsolete labels in this benchmark, so status-stratified ranking quality for those classes is not evaluable. Full case-level analysis is in `results-verified/case-level-results.csv`.
