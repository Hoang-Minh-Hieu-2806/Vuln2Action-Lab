# Phase C.2 Preflight Inventory

Evaluation date: 2026-12-16

## Repository state

- Branch: `feat/llm-judge-eval`
- HEAD: `5f9ce801d76a2c89623686b62252eaebef2112d0`
- Working tree was intentionally dirty before Phase C.2; `git diff --check` passed.
- Tracked modified files at preflight: README, FastAPI app/routes, GUI/template, NVD/CVE domain, CAPEC retrieval, Exploit mapper, GUI/NVD tests (12 tracked paths total).
- Untracked pre-existing Phase B/C/C.1 paths: `reports/exploitdb-integration/`, `reports/real-cve-demo/`, ExploitDB build script/package/tests, CVE resolver/tests. These are preserved.
- No existing CAPEC evaluation report directory existed before this phase. Only this new report directory is created in Phase C.2.

## File ownership and safety

- Phase B: `src/vuln2action/connectors/cve_resolution.py`, `api/routes/cve.py`, NVD/CVE domain changes, `src/vuln2action/retrieval/capec.py`, related tests and `reports/real-cve-demo/`.
- Phase C: ExploitDB mapping modules/scripts/tests and shared changes in `api/main.py`, `api/routes/analysis.py`, `gui/app.py`, GUI template, README.
- Phase C.1: reports under `reports/exploitdb-integration/`; no source changes were made in that phase.
- Shared files are high-conflict and are inspected only. No runtime code or datasets are modified in C.2.

## Data inventory and observed source status

| Path | Role | State / provenance |
|---|---|---|
| `data/raw/capec/capec_latest.xml` | Pipeline CAPEC source | Present locally; XML metadata CAPEC 3.9, Date 2023-01-24; 3,849,998 bytes; local SHA-256 recorded in report 01 |
| `data/raw/cwe/cwec_latest.xml` | CWE source used to build reproduction catalog | Present locally; XML metadata CWE 5.0, Date 2026-10-28; 19,105,731 bytes; local SHA-256 recorded in report 01 |
| `data/processed/reproduction/capec.json` | Processed catalog used by Flask | Present locally, 615 records; no local processing manifest/stats present |
| `data/processed/reproduction/cve_capec_candidates.jsonl` | Per-sample candidate rows loaded by Flask | Present locally; directory's `DEMO_FIXTURE.md` says fixture derives from tracked samples and must not be used for research metrics |
| `data/processed/reproduction/cves.jsonl` | Local CVE records for GUI | Present locally; only three sample CVEs |
| `data/processed/reproduction/cwe_capec.jsonl`, `stats.json`, `manifest.json` | Expected full reproduction artifacts | Not present in this checkout |
| `evaluation/datasets/retrieval_benchmark.json` | Local retrieval benchmark | Present, tracked; source provenance and contents are inspected in report 04 |
| `evaluation/datasets/capec_benchmark.json` | CVE2CAPEC membership benchmark | Present, tracked; builder documents relation-closure circularity |
| `evaluation/datasets/capec_independent.json` | Independent example-based benchmark | Present, tracked; freeze documentation and hash are inspected in report 04 |

Raw source files are local snapshots. No new source download or regeneration is performed. In this checkout the processed reproduction directory is a small demo fixture, not the claimed full paper reproduction dataset; absence of its original build manifest prevents proving exact generation provenance from this directory alone.

## Call graph (preliminary)

**Flask:** resolver → source-assigned CVE CWE list → direct CAPEC relation edges from processed `capec.json`, augmented by CVE-keyed `cve_capec_candidates.jsonl` rows → TF-IDF over candidate IDs → optional CVE-keyed precomputed CAPEC selection if it is within the candidate set → selected CAPEC execution flow → technique text lookup → precomputed ExploitDB semantic index.

**FastAPI:** resolver → `analyze_cve` → `resolve_capec` → `default_capec_index` parses `data/raw/capec/capec_latest.xml` Related_Weakness entries → CWE-to-CAPEC candidate union → TF-IDF ranking in the pipeline → selected CAPEC ID → execution-flow techniques from processed `capec.json` → the same precomputed ExploitDB semantic index.

Shared utilities include the MITRE XML parsers, `CapecIndex`, TF-IDF helpers in `retrieval/capec.py`, GUI `TfidfCapecSelector`, and the common ExploitDB semantic lookup. The two live selectors do not use the same relationship source or selector implementation.

## Tests and research artifacts

Relevant tests include CAPEC parsing/mapping, selection, pipeline integration, CAPEC benchmark/independent benchmark builders/evaluators, Flask GUI, FastAPI analysis, and C.1 ExploitDB integration tests. Existing benchmark files include `retrieval_benchmark.json`, `capec_benchmark.json`, and `capec_independent.json`. No C.2 tests are added; analyses are read-only scripts executed in memory.

## Risks before remediation

1. Processed catalog lacks local full-build provenance; the demo fixture must not be represented as the full dataset.
2. CWE snapshot date (2026) is newer than CAPEC snapshot date (2023), so relations and definitions may not be temporally aligned.
3. The reproduction builder forms a union of CWE-side Related_Attack_Pattern and CAPEC-side Related_Weakness relations; the pipeline index reads CAPEC-side relations only.
4. CAPEC candidate presence is not evidence that a CAPEC is semantically correct for a CVE.
5. The CAPEC benchmark derives labels through CWE-to-CAPEC expansion and is circular for evaluating that expansion.
6. No independent ground truth is available to rank the two relation sources by CAPEC correctness.

No runtime code, source data, model, benchmark, or frozen artifact was modified during preflight.
