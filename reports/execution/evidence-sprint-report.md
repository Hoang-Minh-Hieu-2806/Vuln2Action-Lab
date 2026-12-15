# Evidence sprint report - 2026-12-15

## Scope and result

This sprint followed the evidence plan in `pasted-text-1.txt` on branch `feat/evidence-sprint-20261218`. It adds evaluation harnesses and truthful status reports without changing the protected reproduction executor, validator, planner, labs, frozen demo, dataset labels, or model protocol. It does not establish scientific reproduction.

| Phase | Work and evidence | Status |
|---|---|---|
| P0 - baseline | `d08348d`; baseline suite 370 passed / 6 skipped, Ruff and freeze verifier passed. Protected-file and labs-tree SHA-256 values are pinned in `tests/unit/test_protected_paths.py`. | DONE |
| P1 - SBERT retrieval | Added fixed CVE-level seed-42 20/80 dev/test harness, TF-IDF/Word2Vec/SBERT ranking, dev-only threshold selection, provenance, and overwrite guard. Targeted tests: 16 passed. Full benchmark inputs and a local SBERT model are absent; no retrieval metrics were generated. | PARTIAL; real benchmark BLOCKED |
| P2 - full dataset audit | Inventory and hashes recorded in `full-dataset-audit-status.md`. NVD, ExploitDB, and CVE2CAPEC inputs are absent; the three-row fixture was not audited as paper-scale evidence. | BLOCKED |
| P3 - missing CWE candidates | Added opt-in, default-off TF-IDF CAPEC similarity candidates with scores and explicit inferred provenance. Targeted tests: 14 passed; default-path fixture output hash is pinned. No full snapshot exists, so counts and candidate quality are not evaluated. | PARTIAL |
| P4 - FLAN-T5-base | Prepared separate Kaggle train/eval notebooks and a provenance-checking importer using the frozen T8 split. Static notebook/importer tests: 7 passed. Kaggle was not run; candidate metrics are NOT EVALUATED. | PARTIAL |
| P5 - human review | Added CSV validation, pooled ratings, normalized rating definition, and pairwise unweighted Cohen's kappa. Two synthetic sheets are test-only. Actual completed sheets: 0; reviewers N=0. | PARTIAL; NOT EVALUATED |
| P6 - resources | Ran rule-based local analysis on the 20-case pilot, 3 repeats (60 calls). See `resource-measurement-20261215-v2.json`; results are NOT COMPARABLE to the paper's A100 run. T5 inference was not attempted because available RAM was below 6 GiB. | PARTIAL |
| P7 - synchronization | Updated matrix, deviation/limitations/defense docs, historical audit addenda, and this report. All 17 matrix rows and weighted score were checked. | DONE |

## Environment and data actually present

- Windows 11, AMD64, Intel64 Family 6 Model 154 Stepping 4; Python 3.13.2; PyTorch 2.15.0+cpu; CUDA unavailable.
- Available system RAM at final audit: 3,126,362,112 bytes (2.91 GiB); below the 6 GiB checkpoint-inference gate. Earlier phase-0 readings also remained below 6 GiB. No checkpoint was loaded and no model inference was run.
- Processed CVE data: only the three-row demo fixture, 1,004 bytes, SHA-256 `c785f296f09674b41f83c5c80945223da2bd8e9594f9203c6e1e083c79aab572`.
- CWE catalog: `data/raw/cwe/cwec_latest.xml`, 19,105,731 bytes, SHA-256 `47165a9593def89c69b9ef50c34d99ac68db55df8373613e85e9cc9ceecefb1d`.
- CAPEC catalog: `data/raw/capec/capec_latest.xml`, 3,849,998 bytes, SHA-256 `70279a2dff0cb0ad79e546adb07828335a704ad5210e047e09e986172fc9e34d`.
- `data/processed/reproduction/cve2capec.jsonl` is empty (0 bytes), SHA-256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.
- No `data/raw/nvd/`, `data/raw/exploitdb/`, or `data/raw/cve2capec/` source snapshots, no processed ExploitDB metadata, and no local SentenceTransformer model were found.

## Paper-scale dataset counts

| Quantity | Paper | Local full-snapshot result | Reason |
|---|---:|---|---|
| CVEs | 114,560 | NOT EVALUATED | NVD and full processed snapshot absent |
| CVE-CWE relations | 28,831 | NOT EVALUATED | Full NVD/CWE join absent |
| CWE-CAPEC relations | 46,575 | NOT EVALUATED | CVE2CAPEC source snapshot absent |
| CWE catalog entries | 915 | NOT EVALUATED for paper snapshot | A local CWE XML exists, but no dated paper-equivalent joined snapshot was audited |
| CAPEC catalog entries | 1,024 | NOT EVALUATED for paper snapshot | A local CAPEC XML exists, but no dated paper-equivalent joined snapshot was audited |

The three-row demo fixture is not a substitute for these counts. The full-data audit command was deliberately not run on it.

## Matrix status and calculation

All 17 rows were compared with the committed pre-sprint matrix (`78b6bf7^`). The only status wording change is the resources row: a local result now exists, but it is not comparable to the paper's A100 protocol. Scores remain unchanged.

| Matrix row | Before | After | Weighted points before -> after |
|---|---|---|---:|
| Section 2.1 - dataset join | PARTIAL | PARTIAL | 5 -> 5 / 10 |
| Section 2.1 - dedup/missing CWE | PARTIAL | PARTIAL | 2.5 -> 2.5 / 5 |
| Section 2.2 - CAPEC ranking | MOSTLY COMPLETE | MOSTLY COMPLETE | 7.5 -> 7.5 / 10 |
| Section 2.2 - independent CAPEC review | NOT COMPARABLE | NOT COMPARABLE | 0 -> 0 / 5 |
| Section 2.3 - T5 flow generation | PARTIAL | PARTIAL | 5 -> 5 / 10 |
| Section 2.3 - T5/FLAN evaluation | NOT COMPARABLE | NOT COMPARABLE | 0 -> 0 / 10 |
| Section 2.3 - technique/ExploitDB mapping | PARTIAL | PARTIAL | 5 -> 5 / 10 |
| Section 2.4 - SBERT retrieval | PARTIAL | PARTIAL | 5 -> 5 / 10 |
| Section 2.5 - GUI | PARTIAL | PARTIAL | 2.5 -> 2.5 / 5 |
| Section 2.5 - provenance display | MOSTLY COMPLETE | MOSTLY COMPLETE | 3.75 -> 3.75 / 5 |
| Section 3 - held-out evaluation | PARTIAL | PARTIAL | 2.5 -> 2.5 / 5 |
| Sections 3.1-3.4 - experiment suite | PARTIAL | PARTIAL | 2.5 -> 2.5 / 5 |
| Section 3.5 - resources | NOT IMPLEMENTED | NOT COMPARABLE | 0 -> 0 / 2 |
| Section 3.6 - human review | NOT COMPARABLE | NOT COMPARABLE | 0 -> 0 / 3 |
| Sections 2/7/12 - textual workflow and lab scope | MOSTLY COMPLETE | MOSTLY COMPLETE | 3.75 -> 3.75 / 5 |
| Section 2.5 - API/UI integration | MOSTLY COMPLETE | MOSTLY COMPLETE | 3.75 -> 3.75 / 5 |
| Engineering safety scope | MOSTLY COMPLETE | MOSTLY COMPLETE | 3.75 -> 3.75 / 5 |

Formula is unchanged: COMPLETE=1, MOSTLY COMPLETE=0.75, PARTIAL=0.5, all other statuses=0. Before: 52.5 / 110 = 47.727... -> **47.7/100**. After: 52.5 / 110 = 47.727... -> **47.7/100**. This is implementation coverage under the repository rubric, not a percentage of scientific reproduction.

## Verification results

| Command/check | Result |
|---|---|
| `python -m pytest -q` | **396 passed, 6 skipped, 58.06 s**; skips are opt-in Docker tests; Docker was not started |
| `python -m ruff check .` | PASS |
| `python -m ruff format --check .` | PASS; 320 files already formatted |
| `python -m compileall -q src gui api scripts` | PASS |
| `python scripts/verify_demo_freeze.py` | PASS; SIMULATED artifact, 14 SHA-256 entries verified |
| `git diff --check origin/main` | PASS after removing trailing blank line in the new full-data audit report |
| Protected executor/validator/planner hashes | PASS; match baseline values pinned in `tests/unit/test_protected_paths.py` |
| Protected `labs/` tree hash | PASS; matches baseline value pinned in `tests/unit/test_protected_paths.py` |
| `git diff origin/main -- src/vuln2action/reproduction labs/` | Empty |

No Docker lab, Kaggle run, model training/inference, PoC execution, dataset download, or external scan was performed.

### Static security-diff review

The added Kaggle notebooks contain `subprocess.run` only for `git clone --branch main`, `git rev-parse`, and invoking the repository's training CLI after a future user-initiated Kaggle run. Arguments are passed as lists without a shell; these cells were not executed here. The grep also matches `model.eval()`, which switches a PyTorch model to evaluation mode, not Python dynamic evaluation. The notebook safety test contains a constructed `rmtree` token only to assert that destructive cleanup is absent. No PoC text is executed. Protected reproduction code and labs have no diff.

## Historical-number reconciliation

| Number | Current interpretation | Files retaining earlier value |
|---|---|---|
| 52.5/110 = 47.7/100 | Current matrix score; unchanged through this sprint | `paper-alignment-matrix.md`, defense docs, README |
| 46.6/100 | Historical score in the dated baseline audit before the scoring correction | `pre-defense-baseline-audit.md`, now explicitly labeled historical |
| 370 passed / 6 skipped | Pre-sprint test snapshot, not the current suite | Dated pre-sprint audit reports; this report records current 396 / 6 |
| 363 passed / 6 skipped | Older historical test run | `exploitdb-code-retrieval-report.md`, dated final test report |
| BLEU 0.4802 / ROUGE-L 0.5659 | Historical validation result with target leakage (11,083/11,089 overlap); not generalization | Defense and T5 reports retain it with leakage caveat |
| BLEU 0.1640 / corpus BLEU 0.2581 / ROUGE-L 0.2808 | Existing T8 fixed-group-test results; unchanged and not paper-comparable | Matrix, deviation report and defense docs |
| BLEU 0.7589 / 0.6813; human 86.9%, 4.3/5, 4.4/5 | Paper reference values only | Paper explanation and defense docs label these as paper results |
| 6,578 seconds/flow | Separate historical epoch-5 T5 CPU measurement; not comparable to A100 | README/slide explicitly distinguish it from new rule-only measurement |

## Remaining limits and user actions

1. Supply versioned local NVD, ExploitDB, and CVE2CAPEC snapshots before running the full audit or SBERT benchmark; supply a local SBERT model as well. Do not use the demo fixture for benchmark claims.
2. If testing missing-CWE inference on real data, create a new output snapshot, record source hashes, and assess candidate quality independently. Keep the flag off for the established default dataset.
3. Upload/run the prepared FLAN-T5-base notebooks on Kaggle only after these branch changes are available on the intended `main` revision. Preserve the fixed split and do not tune against its test output. Candidate metrics remain NOT EVALUATED.
4. Obtain completed score sheets from actual reviewers; current reviewer count is zero. Do not use synthetic fixtures as results.
5. Run T5 inference/resource work only on a machine with at least 6 GiB available RAM and suitable compute; report local results as NOT COMPARABLE unless the paper protocol is matched.

No commit was pushed and no merge was performed. Phase commits are kept on `feat/evidence-sprint-20261218` for review.
