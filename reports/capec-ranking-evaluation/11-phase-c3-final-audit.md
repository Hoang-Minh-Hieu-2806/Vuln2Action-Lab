# 11 — Phase C.3 Final Audit

Audit date: 2026-12-16

## Verdict

**COMPLETE for the evaluation/protocol scope; canonical ranker decision is UNDECIDED.** The ranking evaluation, provenance/leakage review, policy comparison, stability checks, decision rationale and C.4 test plan are complete. Runtime ranking behavior was not changed. C.3 does not claim that any CAPEC ranking is semantically correct for a CVE.

## Repository state and preservation

- Branch: `feat/llm-judge-eval`
- HEAD: `5f9ce801d76a2c89623686b62252eaebef2112d0`
- The same 12 tracked files reported dirty at preflight remain dirty; `git diff --name-only` and `git diff --stat` show the exact same list/count (750 insertions, 59 deletions). No tracked file changed during C.3.
- Existing untracked Phase B/C/C.1/C.2 files remain present. New C.3 files are confined to `reports/capec-ranking-evaluation/`.
- No commit, push, branch switch, reset, clean, stash, restore, or destructive operation occurred.
- Runtime source, datasets, checkpoints, models and frozen demos were not modified.

## Scope and evidence

- Reproduced Flask TF-IDF, FastAPI TF-IDF, direct-relation ordering baseline and evaluation-only unified TF-IDF on the same 21 cases/pools.
- Verified all 21 labels against the same full CAPEC Example_Instance in local XML that contains both the saved excerpt and cited CVE; earlier excerpt-based verifier was overstrict and its first-run metrics were discarded.
- Candidate coverage is 12/21; 9 labels cannot be reached by any ranker from the fixed CWE-derived pools.
- Top-1: Flask 9/21; FastAPI 7/21; direct baseline 4/21; unified 9/21. Recall@5: 12/21 for all TF-IDF methods, 11/21 for direct baseline. Reachable-case MRR: 0.8750, 0.7778, 0.5486, 0.8750 respectively.
- The 120-case CAPEC benchmark is circular: 120/120 labels match closure of `label_source_cwe`; excluded from ranking evaluation.
- Deprecated/Obsolete policy comparison is non-discriminating: zero such candidates/labels occur in the 21 cases. The snapshot has 56 Deprecated, 1 Obsolete, 402 Draft, 154 Stable and 2 Usable entries.
- Repeated computation, reversed order, duplicates, empty pool and invalid/unknown CWE diagnostics passed for all four methods. Direct baseline ties in all 21 cases by construction; TF-IDF methods had no returned-score ties.
- Two full evaluator runs with the final same-instance verifier produced identical parsed JSON; both summaries matched `results-verified/results.json` with its case rows removed.

## Leakage and decision

The 21 labels are source-traceable MITRE examples, not human-adjudicated exhaustive ground truth. Six queries contain a CAPEC name phrase; no query contains a CAPEC ID. The unified method is exploratory and was not tuned. There is no dev split or held-out independent human review. Therefore the canonical scoring algorithm remains **UNDECIDED**. Candidate coverage is the larger visible limitation in this sample, but ranking still differs among reachable cases.

## Tests and checks

- Evaluator CLI help: PASS.
- Evaluator primary run: 21/21 labels verified, 4 methods, 21 rows in case-level and coverage CSVs, 4 ranking rows, 3 status-policy rows.
- Reproducibility: PASS (parsed JSON identical across repeated runs; final summary equals stored output).
- `ruff check reports/capec-ranking-evaluation/evaluate_capec_ranking.py`: PASS.
- `git diff --check`: PASS.
- Runtime/API/GUI tests: NOT RUN because runtime code was intentionally untouched; Phase C.3 is not an implementation phase.
- Docker, training, inference, network access, dataset rebuild, exploit/PoC, and heavy benchmark: NOT RUN by scope.

## Deliverables

- Reports `00` through `11` in this directory.
- `evaluate_capec_ranking.py` (research-only evaluator).
- `results-verified/results.json` and four CSV exports. Earlier evaluator-development outputs (`results/`, `results-final/`, and `results-run*.json`) remain untouched, are explicitly superseded, and are excluded from the final manifest.
- `manifest.json` contains SHA-256 for each final report, evaluator and output artifact, as well as input snapshot hashes.

## Phase C.4 prerequisites

The shared service may proceed with candidate generation, provenance preservation, explicit method identifiers and configurable ranking, while retaining the current policy as an option. Do not declare a canonical scorer until a development/held-out protocol with independently reviewed relevance labels is available. Preserve explicit CAPEC status; status filtering should be caller-visible. Keep CAPEC relationship evidence separate from text-ranking evidence.
