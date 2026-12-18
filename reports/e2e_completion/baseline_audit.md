# E2E Completion Baseline Audit

## Repository state

- Branch: `main`
- HEAD: `6989282cd3c29db61d1c71810e5433e707580a94`
- `git status --short --branch`: `## main...origin/main`
- Initial staged, unstaged, and untracked files: none.
- Recent commits: `6989282` (guided demo), `081d105` (Resume6 artifact and Apache lab), `abc58c9` (audit documents).

## Verified artifacts

- P3.3 saved inference bundle: `artifacts/model-generated/resume6-cve-2021-44228-p3.3/`.
- Existing `load_saved_resume6_inference()` passed all manifest, SHA-256, provenance, tokenizer, model-load, and parser checks.
- `raw_generation.txt`: 981 bytes, SHA-256 `14d5fac215c8786dc6075aca735585260352ef8db36c1e5cf2e7eb04f95191b6`.
- `parsed_workflow.json`: 1,678 bytes, SHA-256 `1c8d1b343269593b11b9b2e7dd800b54db7db9c4b6f4829473998e0a0aba4c6b`.
- Source ZIP: SHA-256 `bae85d07a0e1901654c2fe66ba9bc28a9f3fcf3c45d4ae82ac3e2a8a4a9ccd59`.
- Resume6 checkpoint exists outside the repository at the documented recovery path; `final/model.safetensors` is 891,644,712 bytes and SHA-256 matches `cc0619fed09cbb8b00c3f692af1d0cecd3bf7a07c46041222233682b9305dab9`.
- Saved inference is for `CVE-2021-44228`; parsed phases are Explore and Experiment; Exploit is missing. This is saved inference, not a live local generation.

## Existing integration

| Component | Baseline status | Evidence |
|---|---|---|
| Local CVE resolution | Implemented | `CveResolver`, local reproduction records and retrieval benchmark |
| T5 generation | Implemented, opt-in | `T5Generator`, optional checkpoint; default provider remains rule-based |
| Workflow parsing | Implemented | `generation/t5.py` parser and typed `Workflow` |
| Workflow validation | Partial | lab `Validator` reports execution verdicts; no separate semantic/schema quality result |
| Direct ExploitDB mapping | Implemented | exact CVE metadata matching; explicit limitation says not exploitability proof |
| Semantic ExploitDB mapping | Implemented as candidates | manifest-backed precomputed index; legacy model weights are unavailable |
| Pipeline | Implemented, narrower than requested E2E | `run_pipeline`: analysis -> lab manifest -> plan -> simulated/authorized executor -> validator -> evidence |
| Apache dual-target lab | Configured, not run in this audit | digest inputs required; `labctl` scopes resources and verifies vulnerable/patched targets |
| E2E run orchestration | Missing | no run state machine joining resolution, generation, mapping, lab approval, and run-scoped evidence |
| Feedback / retraining loop | Not implemented end-to-end | scripts and research artifacts exist; no approved feedback-to-training pipeline |
| Guided GUI | Implemented presentation routes | `/demo` and stage routes; saved artifact view is integrity-checked |

## Baseline verification

- `python -m pytest -q`: **815 passed, 6 skipped** in 161.79s. Docker tests were skipped because `V2A_DOCKER_TESTS` was not enabled.
- P3.3 artifact integrity check: passed.
- Resume6 weight hash check: passed by streaming SHA-256.
- No model was loaded, no inference was run, and no Docker command was executed by this audit.

## Known blockers

1. `config/models.yaml` selects `rule_based` by default and has an empty T5 checkpoint setting.
2. Resume6 weights are external to the repository. Local model runtime/dependency/memory compatibility is not verified in this baseline.
3. The confirmed model output is incomplete for a full three-phase workflow.
4. Existing `run_pipeline` has no integrated exploit mapping stage; existing mapping code is consumed by GUI/API analysis separately.
5. Apache lab has no verified immutable image digests supplied in the checked-in configuration; no runtime was performed.
6. Current CI run #84 failed in Ruff formatting; nine files were reported unformatted and all later CI steps were skipped.

