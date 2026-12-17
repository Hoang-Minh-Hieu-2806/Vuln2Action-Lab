# Post-merge code and CI audit

Audited the actual merge commit `73cc7e6fd26a8173082ce1390f9d3850d9853f73`, not just its message. Compared relevant code history from `21c135e`, `74d7dff`, `7ce0fe6` and the merge, then read implementation, tests, data metadata and CI workflow.

## Findings

| Area | Source observation | Verification and consequence |
|---|---|---|
| GUI | Flask factory accepts explicit `enable_generation=False` and `enable_nvd_lookup=False`; browser rehearsal used both. Server binds to `127.0.0.1`. HTML labels local retrieval snapshot vs fake sample, CAPEC as prediction, metadata vs semantic candidates, uncalibrated score, and reference flow. | Browser and health endpoint observed; no T5 checkpoint initialized. Raw PoC text is withheld in HTML. See A01–A13 screenshots and 107 focused tests. |
| GUI resolution/provenance | Merge adds sample record resolution/provenance. The sample record is distinctly `SAMPLE / FAKE DATA`; real snapshot records state they are not live NVD verification. | Browser verified Log4Shell snapshot, fake `CVE-2024-0001`, unknown ID and Spring4Shell no-match; details in 03 and 05. |
| CAPEC | Shared service is used by pipeline; CWE normalization helper and policy-aware candidate handling are present. `analyze.py` retains a separate candidate-pool mapping. | No source modification in D.3. Existing C.4/D.1.3 reports and CI run support code-level contracts; this phase did not rerun ranking evaluation or assert quality. |
| CVE resolution | `CveResolver` distinguishes local reproduction, local retrieval snapshot, description-only and unavailable results. Live NVD lookup remained disabled. | Browser status/provenance checked; focused resolver tests included in local run. |
| Evaluation | Seed-45 evaluation output folder contains metrics/status/predictions, but status and metrics both identify `validation`; the notebook source copies `flow_test.jsonl` to a file named `flow_validation.jsonl`, then calls evaluator with `--split validation`. Source split file and evaluation manifest are absent from checkout. | This is the P0 provenance finding; see `02-seed45-provenance-investigation.md`. No output is accepted as verified fixed-test evidence. |
| Frozen demo | Stored validator output is `SIMULATED`; local freeze verifier found 14/14 hashes valid. | CLI smoke also returned `rule_based`, `SIMULATED`, 5 workflow steps. Neither is Docker execution or vulnerability validation. |
| CI | Workflow has Python 3.11/3.12 quality jobs and a separate Docker lab job after quality, with `V2A_DOCKER_TESTS=1` and teardown using `if: always()`. | GitHub run ID `50081811873` (#81) for this exact SHA completed success. Python 3.11 and 3.12 lint/compile/tests/CLI/retrieval/build all succeeded; Docker tests and teardown succeeded. Raw connector result is in `evidence/ci-run81-jobs.json`. This is remote CI evidence, not a local Docker run. |

## Commit scope

`git diff 21c135e..73cc7e6` for the reviewed GUI/CAPEC/CWE files reports 10 files, 650 insertions and 167 deletions, including D.1 browser-state/provenance/UI work and D.1.3 CWE/CAPEC/URL work. The actual merge additionally contains dev-side seed-45 artifacts and split registry. No code is inferred from commit messages alone; final runtime evidence is separately classified.
