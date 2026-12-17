# Phase C.2 Final Audit

Audit timestamp: 2026-12-16 09:43 UTC.

## Executive summary

The two CAPEC relationship sources are not actually different for the local snapshot: the processed catalog is an exact normalized copy of the 615-entry MITRE CAPEC 3.9 XML, and the 1,212 unique CWE–CAPEC pairs agree across CAPEC-side and CWE-side fields. Flask/FastAPI candidate pools agree for all six traced CVEs. The observed EDB semantic candidate-count divergence is caused by different ranking/selected CAPEC behavior, not by differing relationship coverage. Flask and FastAPI use different TF-IDF text construction, query preprocessing, fitting scope, and tie-breaking.

**Recommendation:** use the MITRE CAPEC XML snapshot's direct `Related_Weakness` association as canonical relationship source; treat processed `capec.json` as a derived data/display artifact. Do not choose a canonical ranking configuration from the fixed 21-case test result. No source/data/runtime changes were made.

## Preflight and repository integrity

- Branch: `feat/llm-judge-eval`.
- HEAD: `5f9ce801d76a2c89623686b62252eaebef2112d0`.
- Initial working tree was intentionally dirty; baseline and ownership are in `00-preflight-inventory.md`.
- Tracked dirty paths after work are the same 12 paths recorded at preflight. The only new working-tree paths are under `reports/capec-evaluation/`.
- No Phase B/C/C.1 source/report file was overwritten or removed. Existing raw data, processed artifacts, benchmarks, ExploitDB outputs, model files, and frozen demos were read-only.
- No source code, dataset, checkpoint, model, benchmark or frozen artifact was changed. No branch switch, reset, clean, stash, restore, commit, push, download, Docker, training, or exploit action occurred.
- Final `git diff --check`: PASS. New report whitespace was separately checked. Report manifest JSON validation: PASS.

## Data provenance and quality

- CAPEC raw local file: version 3.9, embedded date 2023-01-24, local SHA-256 `70279a2dff0cb0ad79e546adb07828335a704ad5210e047e09e986172fc9e34d`.
- CWE raw local file: version 5.0, embedded date 2026-10-28, local SHA-256 `47165a9593def89c69b9ef50c34d99ac68db55df8373613e85e9cc9ceecefb1d`.
- The repository downloader declares MITRE CAPEC/CWE URLs, but no retrieval timestamp or signed/upstream checksum exists for these ignored local snapshots.
- Catalogs contain 615 unique CAPEC IDs and 984 unique CWE IDs. CAPEC source has 1,214 raw relationship rows, two duplicate rows, 1,212 unique pairs; CWE source has 1,212 rows and pairs. Pair sets are exactly equal. There are no invalid IDs or dangling references.
- CAPEC statuses include 56 Deprecated and 1 Obsolete; the selector domain model drops status, and one unique relation points to one such entry. There are 44 empty CAPEC descriptions.
- Processed reproduction directory is explicitly a three-sample demo fixture, not the 114,560-CVE research dataset. It has no stats/manifest/full CWE-CAPEC relation file. Its 615 CAPEC records and 1,212 associations exactly equal the current raw CAPEC parse.

## Selector and benchmark findings

- Candidate ID sets were identical for each of the six traced inputs (five nonempty sets and Struts empty).
- Log4Shell: 55 CAPEC candidates; Flask selected CAPEC-136 and FastAPI CAPEC-110, yielding 18 versus 6 downstream precomputed technique-to-EDB rows.
- Struts: CWE-755 had no CAPEC candidate in this catalog; both return CAPEC unavailable.
- Shellshock: both selected CAPEC-88, 24 downstream rows.
- Samples: both selected CAPEC-591 for sample 1, different CAPEC-7/CAPEC-66 for sample 2, both CAPEC-126 for sample 3. Direct ExploitDB results were not changed.
- On the fixed 21-case independent label set and identical candidate pools, Flask-style global TF-IDF yielded 9/21 Top-1 and FastAPI-style candidate-only TF-IDF yielded 7/21; both achieved Recall@5 12/21. Nine labels were unreachable. This is exploratory test-set comparison, not a basis for tuning or selecting a ranker.
- The 120-case CVE2CAPEC benchmark is circular for evaluating the CWE-to-CAPEC relation source and was not scored as independent evidence.

## Decision and migration design

CAPEC XML `Related_Weakness` is recommended as canonical relation source due to direct source semantics and embedded version metadata. Processed JSON remains a validated derived/cache artifact. Ranking implementation remains undecided pending a development protocol. Reports 06–08 specify shared service result/provenance, Flask/FastAPI adapters, compatibility constraints, staged migration/rollback and tests. No migration is implemented.

## Remaining limitations

1. Local XML bytes are not independently verified against upstream; acquisition timestamp is unknown.
2. CAPEC release date is 2023 and may not be current; no update/download was allowed.
3. Ranking variants need a predeclared development protocol; fixed evaluation labels must remain untouched.
4. Independent CAPEC examples are illustrative and sparse; they cannot establish complete CVE-to-CAPEC correctness.
5. Deprecated CAPEC inclusion policy is unresolved.
6. Full reproduction source artifacts are unavailable in this checkout; the local processed directory is only a demo fixture.

Verdict: **COMPLETE for the C.2 source audit, comparative evaluation, canonical relationship-source recommendation, and architecture/migration/test design. No runtime implementation was requested or performed.**
