# Final comprehensive audit (2026-12-14)

## Executive summary

The current `main` checkout contains a substantial research prototype: CVE/CWE/CAPEC/ExploitDB dataset builders, TF-IDF and Word2Vec CAPEC selection, T5 dataset/training/inference/evaluation code, technique-to-ExploitDB mapping, optional SBERT mapping and bounded PoC text retrieval, a Flask UI/API, typed evidence, and an allowlisted local-lab pipeline.

It is **not a paper reproduction**. The checkout has only the three-CVE demo fixture, not the paper-scale 114,560-CVE data; the local checkpoint is epoch 5; T8 group-test corpus BLEU is 0.2581 with 18 unique generated outputs for 17 reference targets, with per-CAPEC output concentration; human scores and comparable FLAN-T5/resource experiments are absent; one live PoC fetch is evidence of a smoke check only. Under the disclosed, implementation-only rubric in `paper-alignment-matrix.md`, current paper-method implementation coverage is **47.7/100** under the updated rubric. Do not describe this as scientific reproduction percentage.

Wednesday readiness: **engineering demo: moderate; research results: limited; defense: viable if deviations and evidence labels are stated clearly**. Safest main demo is the reference-only GUI plus the frozen SIMULATED artifact. The separate `cve-001` toy lab PASS artifact can be shown as historical local-lab evidence, with its fixed-marker scope stated. No lab was started in this audit.

## 1. Repository state

- Branch: `main`.
- Baseline HEAD at start of this follow-up: `1d11abb13d32f4574d1ff1b006b16397c1fbdfe4`; current audit changes are uncommitted in the working tree.
- `origin/main` points at the same commit.
- Initial working tree had one user-owned untracked file: `docs/paper-progress-assessment-vi.md`; it was left untouched.
- Branch divergence: local `dev` is 7 commits behind `origin/dev`; `origin/dev` has one commit not in `main` (`7573df3`, resume epoch target/protocol). Remote feature branches are ancestors/older than current main. No branch was merged or switched.
- Working tree after audit contains intended edits to `gui/app.py`, `tests/unit/test_gui.py`, `docs/paper-reproduction.md`, plus new audit/defense documents; the user-owned untracked assessment remains untouched.
- No commit or remote action was performed.

## 2. Architecture observed

See the Mermaid diagram in `paper-alignment-matrix.md`. The implementation has two tracks:

1. Research path: connectors and dataset builder → CAPEC ranking → reference flow/T5 → technique/ExploitDB mapping → optional SBERT/code retrieval → Flask GUI.
2. Local reproduction path: typed pipeline → planner → allowlisted executor → validator → evidence.

The two tracks are not a single end-to-end paper pipeline: Stage 1 receives only the CVE description per its audited training protocol, while CAPEC context remains separate reference metadata; retrieved PoC text is never passed to the lab executor. This is a sound safety boundary but a material integration difference from any claim of automated exploit reproduction.

## 3. Dataset and model

- `data/processed/reproduction` in this checkout is a small fixture (3 CVEs), with an empty CVE2CAPEC reference file and no full prediction/technique map.
- Paper-scale data and reported snapshot counts live outside Git or were produced in an external environment. This audit did not regenerate or overwrite them.
- The paper-faithful builder command in `docs/paper-reproduction.md` was corrected from 55,000 to 114,560 CVEs. The separate latest-CVE alternative remains 55,000.
- `checkpoint-3465/model.safetensors` exists locally (891,644,712 bytes); trainer metadata says epoch 5, global step 3465. This is evidence of checkpoint weights, not evidence of a successful inference in this audit.
- GUI checkpoint ID, model-weight SHA-256/status, and CVE-only input protocol are surfaced. The hash covers the weights file only; tokenizer/config/full directory are not hashed. GUI generation is not lab validation.

## 4. Evaluation validity

| Evaluation | Local evidence | Valid interpretation |
|---|---|---|
| CAPEC paper-style benchmark | Word2Vec 87/100, TF-IDF 86/100 | Circular reference labels sharing CWE→CAPEC candidate source; not independent accuracy |
| CAPEC independent cases | 21 cases; coverage 12/21; TF-IDF 0.3333, Word2Vec 0.1905 | Better independence but small and not the paper's two-reviewer 100-case sample |
| T5 older validation | BLEU 0.4802; 11,083/11,089 targets overlap train | Leakage; not generalization evidence |
| T8 fixed group test | 8,303 rows; sentence BLEU .1640; corpus BLEU .2581; ROUGE-L F1 .2808; 18 distinct predictions | Honest local group-split result, different protocol from paper, output concentration for some CAPEC labels (the 18-vs-17 unique count alone does not establish severe collapse) |
| Stage 2 fixed test | BLEU .2817, ROUGE-L F1 .3711; 10,117 rows | A separate CVE-only task/protocol, not comparable to paper Table 5 |
| PoC fetch | One EDB-46000 text retrieval; SHA-256/source recorded | Single-record smoke evidence; not retrieval benchmark |
| Human evaluation | Blank candidate/reviewer package | No ratings; paper's 20×3 expert evaluation not reproduced |
| Resources | Historical CPU smoke only | Not comparable to paper A100/2.67s/20 cases or GPU memory values |

Paper Table 5 reports T5 BLEU .7589 and FLAN-T5 .6813. Table 6 reports correctness 86.9%, completeness 4.3/5 and clarity 4.4/5. Those numbers remain paper reference values and are not local results.

## 5. Security and software quality review

### Findings

- **Fixed in working tree:** GUI API previously included every cached PoC in `technique_map` in `exploit_code_evidence`, even when unrelated to the selected flow. It now serializes only snippets attached to the displayed CAPEC reference flow and deduplicates them. A regression case with an unrelated cached snippet was added.
- Exploit retrieval is optional, size-bounded, validates file type/content, avoids automatic redirects per its implementation/report, caches locally and records source/hash. Retrieved text is rendered as escaped text and is never sent to an executor.
- GUI binds to `127.0.0.1`; lab host ports bind to `127.0.0.1`. The cve-001 target binds inside its container to `0.0.0.0`, which is expected for container networking; published ports are loopback-only.
- Executor uses allowlisted lab/action configuration and argument-list subprocess invocation (not shell string execution). The lab controller also uses argument lists and timeouts.
- Static review did not identify an arbitrary shell path from model output. This is source inspection, not a penetration test.
- Remaining GUI provenance gap: checkpoint hash covers weights only, not tokenizer/config/full directory; inference was not exercised in this smoke. CAPEC reference context is explicitly separate from model conditioning; generated output is not validated by the lab.
- Remaining evaluation/data risk: demo fixture and full external dataset have different coverage. Never present full-dataset counts as current checkout state.

### Not executed

Docker lab, exploit execution, batch downloads, external scans, model inference, Kaggle, and large training were not run. Historical Docker CI/artifact evidence must be identified as historical, not current-run evidence.

## 6. Tests and verification

- `python -m pytest -q`: 370 passed, 6 skipped in 49.23s. Skips include Docker-dependent tests; Docker was not started.
- `python -m ruff check .`: PASS.
- `python -m ruff format --check .`: PASS (292 files).
- `python -m compileall -q src gui api scripts`: PASS.
- `git diff --check`: PASS (Git emitted line-ending normalization warnings for two Markdown files).
- CLI `--list-samples`: PASS; three fixture CVEs listed. `--sample CVE-2024-0001 --json-only`: exit 0 and emitted the JSON simulation payload.
- API TestClient `POST /analysis`: HTTP 200. An exploratory `GET /health` returned 404 because no such route exists; it is not counted as a passing check.
- Flask TestClient `/` and `/api/analyze?cve_id=CVE-2024-0001`: HTTP 200. T5 was deliberately disabled; this was not model inference.
- `python scripts/verify_demo_freeze.py`: PASS; frozen artifact is provider `rule_based`, verdict `SIMULATED`, with 14 verified SHA entries.
- T5 decoding sweep and actual model inference: NOT RUN due checkpoint/runtime memory constraints; no model behavior is inferred from mere checkpoint presence.

## 7. Readiness

- **Engineering readiness:** moderate; code/tests and safe component boundaries exist; full dataset is absent and GUI provenance/integration remain incomplete.
- **Research readiness:** low-to-moderate; several methods and local metrics exist, but key paper protocols are not reproduced, CAPEC circularity and per-CAPEC T5 output concentration materially limit conclusions.
- **Demo readiness:** moderate for a read-only fixture GUI and frozen evidence. No current Docker/model run is claimed.
- **Defense readiness:** achievable with honest scope: explain method, show real implementation, compare local metrics, disclose leakage/collapse, and describe further experiments.

See `paper-alignment-matrix.md`, `paper-alignment-roadmap.md`, and `docs/defense/` for detailed evidence and the Wednesday sequence.

## Evidence sprint addendum — 2026-12-15

This is an addendum to the dated 2026-12-14 audit; the test totals and Git state above describe that earlier snapshot. The later evidence sprint added a default-off missing-CWE similarity path, a fixed-split SBERT retrieval harness, a blocked full-data audit report, a prepared but unrun FLAN-T5-base Kaggle protocol, a human-score importer (N=0 actual reviewers), and a local rule-based resource measurement. The new CPU measurement is not comparable to the paper's A100 result. The implementation-only score remains 52.5/110 = 47.7/100 because no matrix status change added weighted points. See `reports/execution/evidence-sprint-report.md` for the final audit and current verification results.

## Current Git scope

No branch merge, commit, or push is part of this follow-up. The baseline repository HEAD is `1d11abb13d32f4574d1ff1b006b16397c1fbdfe4`; the code and documentation changes described here are uncommitted. Historical branch operations mentioned in older test reports are not evidence of the current checkout state.
