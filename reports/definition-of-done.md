# Definition of Done — Vuln2Action-Lab roadmap

Distinguish these states; never use DONE for a lower state.

| State | Meaning |
|---|---|
| Implemented | Code exists and is reviewed |
| Tested | Unit/integration test exists and passes locally |
| Experimentally evaluated | Metrics produced from a real run with recorded config/artifact |
| Reproducible | Third party can regenerate artifacts from repo + documented inputs |
| Demonstrable | A live demo path exists with saved log/screenshot |
| Ready for release | External consumers and compatibility verified |

## Per workstream acceptance criteria

### Core engineering
- **CI on `dev`**: trigger present in `.github/workflows/ci.yml`; a GitHub run on push to `dev` is success. Evidence: run URL. Status: tested (run #6 historical).
- **Docker CI job**: separate job, `needs: quality`, `V2A_DOCKER_TESTS=1`, 6 integration tests pass on GitHub runner, teardown `if: always()`, no orphan containers. Evidence: `.github/workflows/ci.yml` `docker-lab` job. Status: verified by GitHub Actions run #19 (`46652589501`), commit `56d4bd0`, conclusion `success`, 2026-12-01T13:07Z.
- **Executor safety**: non-local target rejected before subprocess; generated text never in argv; manifest-only commands; no `shell=True`. Evidence: `test_executor.py` + integration assertion tests. Status: tested.
- **Schema change**: old artifact loads, new artifact round-trips, strict external impact documented. Evidence: `tests/unit/test_evidence_provenance.py`, `reports/public-schema-compatibility-audit.md`. Status: tested; external NOT EVALUATED.

### Research and evaluation
- **Dataset claims**: counts must be recomputed from an artifact with SHA-256; doc-only is NOT VERIFIED. Evidence: dataset file + hash. Status: not done.
- **Independent CAPEC benchmark**: frozen file + hash + protocol + limits. Evidence: `docs/evaluation/capec-independent-freeze.md`. Status: done (freeze), metrics doc-only.
- **Leakage statement**: report states 11,083/11,089 overlap and that BLEU is not generalization. Evidence: `docs/t5-stage1-eval-vi.md`. Status: documented.
- **Stage-1 result**: `metrics.json`, `predictions.jsonl`, `training_config.json`, checkpoint metadata, real epoch/precision/GPU recorded. Evidence: `data/external/resume_cp3465/`, `docs/t5-stage1-final-vi.md`. Status: verified for observed validation only; full weights not local.
- **Human evaluation**: authoritative `splits.json` case list, 20 outputs, protocol, rubric, form, advisor-filled scores, 1-reviewer declaration. Evidence: `artifacts/human-eval/candidate-rule-based-20261201/` + `docs/human-evaluation/`. Status: candidate package generated with 20 real rule-based workflows and blank scores; AWAITING REVIEWER and authoritative split still unavailable.
- **Group-split**: group ids disjoint across train/val/test, overlap report, fixed test. Evidence: `data/external/t8_group_split/split_manifest.json`, `leakage_report.json`, `split_assignments.jsonl`, `docs/evaluation/t5-group-split-plan.md`, `data/external/t8_full_eval_output/README.md`, `data/external/t5_stage2_full_eval_output/README.md`. Status: manifest verified (171 groups, overlaps 0) and deterministic rebuild; fixed test evaluated once (stage-1 BLEU 0.1640/8,303 rows, stage-2 BLEU 0.2817/10,117 rows); not paper-comparable.

### Integration and presentation
- **GUI**: `reference_flow` and `generated_flow` separate fields; local checkpoint → generated flow labelled `observed generated – chưa validated`; no checkpoint → generated null with status. Evidence: `test_gui.py` + browser screenshots. Status: implemented; frozen demo still SIMULATED/reference-only.
- **Demo pack**: command from CVE input to evidence output runs from clean clone; PASS/FAIL and evidence captured; screenshot and log saved. Evidence: `report.json`, log, screenshot. Status: partially done (code exists, pack not frozen).
- **Paper deviation report**: no `PENDING KAGGLE ARTIFACT` unless explicitly BLOCKED; deviation rows updated with SBERT, GUI generated flow, stage-2 and group-split fixed test; no overclaim. Evidence: `docs/paper-deviation-report-vi.md`. Status: current through commit `5a64783`.
- **Defense readiness**: can explain retrieval, generation, lab, evidence, limitations, and can reproduce the demo live. Evidence: `reports/demo-and-defense-checklist.md` 4/4 ticked, Q&A/claims/limitations docs. Status: ready with limitations after user confirmation.

## Global release gate

All of: tested + experimentally evaluated + reproducible + demonstrable + external compatibility verified.
A project can be **minimum defensible** without the global release gate, but must
state exactly which gates are missing.
