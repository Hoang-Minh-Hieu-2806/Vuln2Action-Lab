# 01 — Existing Ranking Implementation Reproduction

Audit date: 2026-12-16. Runtime source was read only.

## Actual ranking paths

| Path | Candidate source | Documents / query | Fit scope | Ordering and behavior |
|---|---|---|---|---|
| Flask `gui/app.py:create_app().analyze` | For resolved CVEs, union of CWE edges in processed `capec.json` and CVE-keyed candidate JSONL rows; description-only mode uses the catalog | `capec_selection_text`: name + description; raw CVE description | `TfidfCapecSelector` fits the full CAPEC catalog at app construction | Descending cosine then numeric CAPEC key. Selector considers positive scores; GUI also returns up to 12 candidates including zeros. Optional precomputed Word2Vec selection can override chosen item if it is among candidates. |
| FastAPI pipeline `analyze_cve → resolve_capec → rank_candidates` | CWE lookup over `CapecIndex` parsed from the local CAPEC XML | CAPEC ID + description with name repeated; query passes through `split_camel_case` | TF-IDF is fit per request to the current candidate documents | `_rank` omits zero scores; descending cosine then lexical CAPEC ID. CAPEC index is cached. |

The source-of-candidates is equal for all 21 fixed benchmark cases by evaluator assertion against the current CAPEC XML CWE closure. The divergence under evaluation is ranking behavior, not source choice. This statement is scoped to that benchmark and local snapshot.

## Frozen benchmark reproduction

Input SHA-256: `evaluation/datasets/capec_independent.json` — `93128e50b5f694214f46b269979da151acc6f3a9860a06b151a718e937ad49c8`.

All 21 candidate pools matched current XML relations. Four methods ran against those exact pools. Repeated evaluator output was byte-equivalent at the parsed JSON object level across two full runs; within-evaluator three-run, input-order reversal, and duplicate invariance checks passed for every method.

The first label verifier incorrectly required each 400-character evidence excerpt itself to include the cited CVE. The benchmark builder truncates `Example_Instances` text after selecting CVEs from the full text, so citations can lie beyond the excerpt. The verifier was corrected to independently check that the excerpt occurs in the matching full local XML example and that the same full example contains the case CVE. Final verification: 21/21. The superseded first-run metrics are invalid and excluded.

## Reproduction commands

```powershell
python reports/capec-ranking-evaluation/evaluate_capec_ranking.py --help
python reports/capec-ranking-evaluation/evaluate_capec_ranking.py --output-dir reports/capec-ranking-evaluation/results-verified
ruff check reports/capec-ranking-evaluation/evaluate_capec_ranking.py
git diff --check
```

The evaluator is research-only and does not import or modify API runtime state beyond calling the existing local selector/index functions in process. Earlier `results/`, `results-final/` and `results-run*.json` outputs came from verifier development and are superseded; `results-verified/` is the final artifact set.
