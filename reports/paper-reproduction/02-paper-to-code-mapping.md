Audit date: 2026-12-17 (Asia/Saigon). Repository SHA: `73cc7e6fd26a8173082ce1390f9d3850d9853f73`. Phase E0: source/data read-only; additive documentation only.

# Paper-to-code and test mapping

## Counting rule

IMPLEMENTED means an inspected component performs the described operation, not that a comparable experiment succeeded. PARTIAL means code/artifacts cover part or differ materially. MISSING means required experiment/evidence was not found in scope. UNVERIFIED means material exists/described but cannot establish the requirement. Listed tests are existing test source, **not executed in E0**.

| ID | Status | Source / test evidence | Remaining gap |
|---|---|---|---|
| P01 | PARTIAL | `scripts/download_reproduction_data.py`, `scripts/build_reproduction_dataset.py:50`, `connectors/reproduction.py` | Author snapshots/full raw NVD absent; local catalog dates differ. |
| P02 | PARTIAL | `connectors/reproduction.py:190`, builder `--infer-missing-cwe` | Optional TF-IDF hypotheses, not recovered paper inference protocol. |
| P03 | PARTIAL | `connectors/reproduction.py:153`, `:172`, `:190`; shared catalog | Pair builders exist; candidate/flow selection aggregates by CVE. |
| P04 | IMPLEMENTED | `mapping/tfidf.py`, `mapping/word2vec.py:20`, `mapping/ranking.py`; `test_capec_selection.py`, `test_vector_math.py` | Algorithm components present; exact corpus/parameter parity and quality unverified. |
| P05 | MISSING | Independent CAPEC dataset/evaluator, `docs/evaluation/capec-independent-freeze.md` | Small independent set is not paper's 100/two-reviewer protocol. |
| P06 | IMPLEMENTED | `generation/flow_dataset.py:28`, `:47`, `:73`; `test_flow_dataset.py` | Phase/target construction exists; corpus acceptance is separate. |
| P07 | PARTIAL | `generation/t5.py:58`, `:287`, `scripts/train_t5.py`; `test_generation_t5.py`, `test_t5_dataset.py` | One-model code; artifact/input/provenance differences unresolved. |
| P08 | PARTIAL | Trainer; `evidence/model-config-inventory.json`; `test_t5_scripts.py` | Configurable training, historical early stops, missing exact paper settings. |
| P09 | PARTIAL | `mapping/exploit.py:43`, `scripts/map_techniques_exploitdb.py:48` | W2V/SBERT present; matched TF-IDF technique ablation/relevance evidence missing; threshold wiring gap. |
| P10 | PARTIAL | `generation/flow_dataset.py:111`, `:160`; `test_flow_dataset.py` | CVE input retained, descriptions truncated, unmatched techniques kept; new accepted corpus absent. |
| P11 | PARTIAL | Trainer `--stage 2`; Stage-2 notebook/eval artifacts | Stage flag is not two-model contract; local trained Stage-2 weights not observed. |
| P12 | PARTIAL | `mapping/exploit.py:166`, `connectors/exploitdb_code.py`, `scripts/benchmark_sbert_retrieval.py` | Pinned local SBERT/relevance benchmark not established; original corpus unresolved. |
| P13 | PARTIAL | `gui/app.py:289`, `:555`, assets; `test_gui.py`, `test_gui_remediation.py` | Reference default/one optional checkpoint; not two-stage runtime. Raw code display intentionally withheld. |
| P14 | PARTIAL | `connectors/reproduction.py:257`, `scripts/build_group_split.py`; registry | Old splits CLOSED; source/parent lineage requires recovery; new protocol needed. |
| P15 | PARTIAL | `scripts/evaluate_t5.py:69`, `:115`, `:148`; `test_t5_scripts.py` | Metrics exist; task/aggregation parity absent; seed45 not verified test. |
| P16 | PARTIAL | CAPEC evaluators and ranking reports | Some comparisons exist, not aligned attack-step ablation; paper conflicts. |
| P17 | MISSING | `notebooks/kaggle/flan_t5_base_group_split/` scaffold | No completed comparable FLAN artifact observed. |
| P18 | UNVERIFIED | `evaluation/retrieval/evaluate_capec.py`; reference-membership comparisons | Original 100 cases unrecovered; membership not independent relevance. |
| P19 | MISSING | `scripts/measure_resources.py`; rule-based historical pilot | No comparable T5/A100 20-CVE measurement verified. |
| P20 | MISSING | Human-review preparation/ingestion scripts; historical N=0 | No completed independent 20x3 expert evaluation established. |
| P21 | UNVERIFIED | Paper data availability, PDF, research docs | No authenticated author dataset/config/checkpoint release located. |
| P22 | IMPLEMENTED | `reproduction/executor.py:20`, `validator.py:8`, GUI provenance/withholding | Source boundary exists; execution and workflow correctness separate. |

Counts: IMPLEMENTED 3; PARTIAL 13; MISSING 4; UNVERIFIED 2. No weighted score. Historical 47.7/100 used another implementation-coverage rubric, not scientific reproduction.

Abbreviated component paths are under `src/vuln2action/`; test basenames under `tests/unit/`. Symbol locations and hashes: `evidence/source-audit.json`. Source inspection does not assign new UNIT_TESTED/INTEGRATION_TESTED status.

## Extensions excluded from paper counts

| Extension | Current state | Required proof |
|---|---|---|
| Two-model registry + dataset lineage | PARTIAL checkpoint fields; full registry missing | Manifest/hash/compatibility tests and accepted artifacts |
| Stage1 -> mapper -> Stage2 online | MISSING | Contract tests and approved real inference trace with both model IDs |
| Generated-step-to-observation linkage | PARTIAL fixed allowlisted validator | Explicit per-step support/rejection and independent observation |
| Real-CVE Docker vertical slice | MISSING for proposed real CVE | Pinned isolated lab, counterfactual, observation and teardown |
| Cross-stage correlation/provenance | PARTIAL evidence package | One run ID, all artifacts/IO hashes and distinct states |
