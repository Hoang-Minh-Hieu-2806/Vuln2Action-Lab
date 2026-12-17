# Claim audit and final E0 report

## Claim classifications

| Claim | Evidence | Status | Allowed wording |
|---|---|---|---|
| Original paper located/read | 13-page local PDF hash; publisher identity | VERIFIED IN SOURCE | ?E0 extracted methodology from the supplied paper.? |
| CAPEC/CWE ranker components exist | Code and existing tests | VERIFIED IN SOURCE; UNIT_TESTED historically only | ?Implementations and tests exist?; no new test run. |
| Stage1 model weights exist | Artifact inventory | VERIFIED IN SOURCE | ?Weight files are present?; not loadable/compatible claim. |
| Seed45 is fixed-test | Metadata says validation; source split/manifest missing | BLOCKED / PROVENANCE_UNVERIFIED | ?Historical validation-labeled output; intended test input, membership unverified.? |
| GUI uses trained two-stage pipeline | One generator in current call paths | NOT IMPLEMENTED | Do not claim integrated Stage1+Stage2 inference. |
| CI81 Docker job passed | Supplied historical D3 report | CI VERIFIED (historical) | ?Reported CI81 cve-001 Docker integration success?; not local/E2E. |
| Local GUI/browser works | No runtime in E0 | NOT TESTED | No current browser claim. |
| Model generated valid workflows | No model loaded | NOT EVALUATED | No generation-quality claim. |
| Human evaluation matches paper | No reviewer evidence accepted | NOT EVALUATED; N=0 historical | No reviewer-result claim. |
| 47.7/100 reflects science reproduction | Historical rubric is implementation coverage | NOT COMPARABLE | Call it disclosed implementation-coverage score only. |
| cve-002/003 placeholders | Current toy validators exist | SOURCE CORRECTION | ?Implemented teaching simulators; not real-CVE labs.? |
| Similarity score is probability / exploit verified | No calibration/verification | NOT EVALUATED | Score is ranking similarity; verification false. |
| Full Docker/E2E validated | CI tests cve-001, not model chain | NOT VERIFIED | No blanket E2E claim. |

E0 performed no unit, integration, full pytest, Ruff or model tests. Existing test files/CI reports are source or historical evidence only. No screenshots/browser observations were created. No seed42-45 rerun, T5 load, Docker, training, live NVD, PoC or exploit was run.

## Verdict: COMPLETE for E0 only; reproduction status PARTIAL / NOT COMPARABLE

The full paper was found and its methodology/ambiguities were extracted. Twenty-two requirements mapped: 3 component-implemented, 13 partial, 4 missing, 2 unverified. The repository has useful reusable components, but lacks authenticated paper snapshots, completed comparable human/FLAN/A100 experiments and integrated two-stage model-to-lab trace. Seed45 remains PROVENANCE_UNVERIFIED. No arbitrary coverage percentage is assigned.

### Dataset verdict

- Reusable operationally after version/license pinning: local CAPEC/CWE catalogs, ExploitDB metadata, fixture sets; not automatically paper-equivalent labels.
- Regression/forensic only: retrieval benchmark and prior CAPEC independent sets; previous exposure blocks fresh-test use.
- Needs provenance recovery/rebuild: full NVD corpus, paper-window ExploitDB, T8-derived flow datasets and Stage2 enriched rows.
- Test: seed45 cannot be called test; preserve historical split assignments and build new immutable protocol only with approval.

### Model verdict

- Stage1 checkpoints exist (~892MB weights) but E0 did not load or hash large files; provenance/compatibility not accepted for a clean study.
- Stage2 local trained weights were not observed; historical predictions/metrics are not a model artifact.
- t5-capec-flows is a small smoke artifact, not proof of paper training.
- FLAN completed artifact not observed. SBERT cache inventory is not exhaustive.
- No model has E0 status beyond artifacts/config inspected; none MODEL_GENERATED or E2E_VERIFIED.

### Runtime verdict

Resolver, CAPEC selection, one-provider GUI/API, offline enrichment, typed planner/executor/validator exist as separate/partial blocks. Stage1 -> online mapper -> Stage2 -> real-CVE lab trace is missing. cve-001/002/003 are teaching simulators; CI81 evidence covers cve-001 only. No local runtime run this phase.

### Resource and next gates

Host observed ~15.7GiB RAM, ~2.09GiB free, ~55.1GiB disk free, no NVIDIA GPU. Report11 provides planning estimates. Exact operation approval package is required before corpus recovery/download, model training/inference or Docker.

Next: owner accepts E0, chooses paper ambiguities and E2/E3 dependency order, approves E1 source/license protocol. E1 begins with planning/schemas and a fresh output namespace; no download until separately authorized. Then E2 Stage1 and E3 mapping/enrichment; Stage2 continuation after E3 acceptance; E4 orchestration; E5 lab approval; E6 frozen evaluation/human review.

## Integrity and handoff

Generated reports 00-14 and evidence are indexed in manifest. Manifest verification result is recorded in `evidence/manifest-verification.json`. D3 preservation result is recorded in `evidence/d3-preservation-verification.json`. Final status is additive; no commit/push. The only permitted changed paths are new files under `reports/paper-reproduction/`; historical `reports/demo-readiness/` remains user work.
