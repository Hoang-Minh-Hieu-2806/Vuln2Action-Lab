# 06 — Determinism and Stability

The evaluator checked each method over all 21 cases:

| Method | Three repeated computations identical | Reversed candidate/CWE order invariant | Duplicate candidate/CWE invariant | Empty result | Invalid/unknown CWE empty |
|---|---|---|---|---|---|
| Flask TF-IDF | Yes | Yes | Yes | Yes | Yes |
| FastAPI TF-IDF | Yes | Yes | Yes | Yes | Yes |
| Direct relation | Yes | Yes | Yes | Yes | Yes |
| Unified TF-IDF | Yes | Yes | Yes | Yes | Yes |

Two end-to-end evaluator invocations also produced identical parsed JSON output before final artifact generation. Final output is preserved under `results-verified/`.

Tie diagnostics (at tolerance 1e-12 among returned candidates): Flask 0/21; FastAPI 0/21; unified 0/21; direct relation 21/21 (expected, all are tied by design). Explicit stable secondary keys avoid dependence on input order: numeric CAPEC key for Flask/unified/direct baseline, lexical ID for existing FastAPI. That difference is part of why exact ranking can diverge in future ties even when scores match.

Determinism means reproducible ordering under the tested local environment and fixed artifacts. It does not mean semantic validity, robustness to a new CAPEC release, or invariance across scikit-learn versions/platforms. Cross-version reproducibility requires locking runtime dependency versions and catalog hashes.
