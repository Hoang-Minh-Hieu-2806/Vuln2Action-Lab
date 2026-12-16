# Phase C.3 Preflight Audit

Audit date: 2026-12-16

## Repository baseline

- Branch: `feat/llm-judge-eval`
- HEAD: `5f9ce801d76a2c89623686b62252eaebef2112d0`
- Working tree is intentionally dirty. Initial `git diff --check` passed.
- The 12 tracked modifications at preflight are exactly: `README.md`, `api/main.py`, `api/routes/analysis.py`, `api/routes/cve.py`, `gui/app.py`, `gui/templates/index.html`, `src/vuln2action/connectors/nvd.py`, `src/vuln2action/domain/cve.py`, `src/vuln2action/mapping/exploit.py`, `src/vuln2action/retrieval/capec.py`, `tests/unit/test_gui.py`, `tests/unit/test_nvd.py`.
- Pre-existing untracked roots/files include `reports/capec-evaluation/` (Phase C.2), `reports/exploitdb-integration/`, `reports/real-cve-demo/`, `scripts/build_exploitdb_mappings.py`, the CVE resolver and ExploitDB packages, and associated tests.
- The new `reports/capec-ranking-evaluation/` directory did not exist at preflight. All C.3 artifacts are isolated there; no dirty runtime file is in scope for modification.

## Ownership and conflict assessment

- Phase B: CVE resolver, NVD/CVE domain, CAPEC resolver changes, corresponding API/GUI/test edits and `reports/real-cve-demo/`.
- Phase C: ExploitDB mapping package, mapper changes, API/GUI integration, tests, build script, README integration notes and `reports/exploitdb-integration/`.
- Phase C.1: audit reports under `reports/exploitdb-integration/`; no runtime source change.
- Phase C.2: `reports/capec-evaluation/`, including `reproduce_benchmark.py`; no runtime/data changes.
- Shared Phase B/C source files remain dirty and are read-only in C.3. Evaluation code and outputs are placed in the new report directory only.

## C.2 artifact verification

`reports/capec-evaluation/manifest.json` exists and lists hashes for the C.2 reports/data. The CAPEC independent dataset SHA is `93128e50b5f694214f46b269979da151acc6f3a9860a06b151a718e937ad49c8`; the circular 120-case benchmark SHA is `8d0ee327ab3c94911c9e0e427270eb7f5298ad77fa39e69b6c6ea1f6186c92e0`. C.2's reproduction script runs read-only and reproduces 21 cases, 9 unreachable labels, Flask-style 9/21 Top-1, and FastAPI-style 7/21 Top-1.

## Relevant files inspected

- Runtime selectors: `gui/app.py`, `src/vuln2action/mapping/tfidf.py`, `src/vuln2action/mapping/corpus.py`, `src/vuln2action/retrieval/capec.py`, `src/vuln2action/pipeline/analyze.py`.
- Data/provenance: raw CAPEC/CWE snapshots, processed reproduction fixture, `evaluation/datasets/capec_independent.json`, `capec_benchmark.json`, and `retrieval_benchmark.json`.
- Benchmark and tests: `reports/capec-evaluation/reproduce_benchmark.py`, `evaluation/retrieval/evaluate_capec_independent.py`, CAPEC selector/mapping/pipeline tests.

## Safety and scope

This phase will only read existing runtime data and create independent evaluator/report artifacts under this new directory. No downloads, API network calls, model training/inference, Docker, exploit execution, benchmark rebuild, runtime edits, report overwrite, commit or push are planned. No conflict was found that blocks report-only work.
