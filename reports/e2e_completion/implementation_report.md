# E2E implementation report

## Verdict: `E2E_PARTIALLY_VERIFIED`

The local pipeline now resolves a local CVE, requires and verifies the exact Resume6 checkpoint before a live T5 call, validates workflow structure, maps ExploitDB evidence, supports append-only human mapping review/feedback, performs read-only static lab preflight, and records per-run integrity metadata. It does not start Docker, execute generated text, or claim reproduction.

## Evidence verified

- Repository baseline: `main`, HEAD `6989282cd3c29db61d1c71810e5433e707580a94`; initially clean before this implementation work.
- Resume6 manifest reported COMPLETE, step 24510, epoch 30.0. The verifier streamed and matched the expected weight, config, tokenizer, tokenizer config, and training-config hashes. This is artifact verification, not local model loading.
- The integrity-checked P3.3 saved Kaggle inference for CVE-2021-44228 has raw output SHA-256 `14d5fac215c8786dc6075aca735585260352ef8db36c1e5cf2e7eb04f95191b6` and parsed workflow SHA-256 `1c8d1b343269593b11b9b2e7dd800b54db7db9c4b6f4829473998e0a0aba4c6b`. Explore and Experiment are present; Exploit is missing.
- The current local preflight reports 3,803,336,704 bytes available, below the 4 GiB configured T5 gate. No live generation was attempted.
- Static Apache preflight finds an internal-only network and bounded resource settings, but the three service image references are not digest-pinned. No Docker daemon or runtime state was queried.

## Implemented behavior

- `E2EPipelineService` requires a local-only T5 provider, explicit checkpoint path, exact Resume6 manifest/identity, and available-memory gate before generation. It preserves model output, validates it structurally, maps candidates, associates a matching lab manifest, and writes unique run artifacts with SHA-256/size metadata.
- `validate_workflow` reports missing phases, empty/malformed output, duplicate IDs, and command-like strings for human review. It does not assess semantic correctness or execute actions.
- `ExploitMappingService` labels exact CVE metadata as `DIRECT_CVE_MATCH` and similarity outputs as `SEMANTIC_CANDIDATE`; neither is verified exploitability.
- Human mapping review requires an existing candidate, a reviewer, a decision, and rationale. Review records are immutable unique JSON events with sidecar SHA-256 manifests. Acceptance is `MANUALLY_REVIEWED`, never `LAB_VERIFIED`.
- Feedback records are append-only, integrity checked, and kept outside training data. Corrections are labelled human-authored; training export remains `NOT_EXPORTED`.
- `inspect_lab_preflight` statically checks internal networks, port publication, host networking, host mounts, privileges, resource limits, and image references. It never invokes Docker. The current Apache result is `LAB_IMAGE_UNVERIFIED`.
- GUI/API exposes local E2E status, workflow, mapping, evidence, final report, mapping review, and feedback. The run page shows candidate classes, the static lab-preflight result, and append-only review/feedback forms. Execution approval remains HTTP 409 `EXECUTION_NOT_IMPLEMENTED`. No action adapter is connected.

## Component matrix

| Component | Implemented | Unit tested | Integration tested | Real execution verified |
|---|---|---|---|---|
| CVE resolution | IMPLEMENTED (local resolver) | UNIT_TESTED | INTEGRATION_TESTED | NOT_RUN in this task |
| Retrieval context | IMPLEMENTED (existing CAPEC/context path) | UNIT_TESTED | INTEGRATION_TESTED | NOT_RUN for new E2E |
| Resume6 verification | IMPLEMENTED (strict manifest and hashes) | UNIT_TESTED | INTEGRATION_TESTED | Artifact hashes verified; model not loaded |
| T5 live inference | IMPLEMENTED (explicit opt-in, RAM-gated) | UNIT_TESTED with mocks | UNIT_TESTED with mocks | BLOCKED by memory gate; no fresh inference |
| Saved inference | IMPLEMENTED (existing integrity-checked loader) | UNIT_TESTED | INTEGRATION_TESTED | P3.3 Kaggle result independently loaded/verified locally |
| Workflow parsing | IMPLEMENTED | UNIT_TESTED | INTEGRATION_TESTED | Saved P3.3 parse artifact verified |
| Workflow validation | IMPLEMENTED (structural only) | UNIT_TESTED | INTEGRATION_TESTED | Semantic correctness NOT_EVALUATED |
| ExploitDB direct mapping | IMPLEMENTED (exact metadata association) | UNIT_TESTED | INTEGRATION_TESTED | Not an applicability/exploitability proof |
| Semantic mapping | IMPLEMENTED (precomputed candidates) | UNIT_TESTED | INTEGRATION_TESTED | Candidate only; legacy provenance limitations remain |
| Mapping review | IMPLEMENTED (append-only human decision records) | UNIT_TESTED | UNIT_TESTED through API | No expert review performed |
| Lab preflight | IMPLEMENTED (static only) | UNIT_TESTED | INTEGRATION_TESTED in E2E mock | `LAB_IMAGE_UNVERIFIED`; Docker not invoked |
| Fixed action adapter | NOT_IMPLEMENTED | BLOCKED | BLOCKED | NOT_RUN |
| Lab execution | NOT_IMPLEMENTED in E2E path | Existing executor unit tests only | BLOCKED | NOT_RUN |
| Reproduction verification | Existing dual-target verifier | UNIT_TESTED | BLOCKED | NOT_RUN |
| Evidence collection | IMPLEMENTED (per-run and review/feedback event hashes) | UNIT_TESTED | INTEGRATION_TESTED | Only mocked run bundles; no live run created |
| Feedback | IMPLEMENTED (append-only human records; no dataset export/training) | UNIT_TESTED | API tested | No feedback submitted by a domain reviewer |
| GUI/API integration | IMPLEMENTED | UNIT_TESTED | INTEGRATION_TESTED | No browser rehearsal in this task |

## Coverage, reported separately

- **Paper architecture coverage:** major data, T5, mapping, GUI and evaluation concepts represented; lab and feedback concepts are not fully implemented.
- **Implementation coverage:** local workflow orchestration, review capture, structural validation, and static preflight are implemented; executable action adapter and live lab orchestration remain absent.
- **Real E2E execution coverage:** saved P3.3 inference exists, but no fresh full run crossed inference → mapping review → lab execution → verification in this task.
- **Scientific reproduction fidelity:** partial. The original PDF/full text and original dataset are unavailable locally; the exact paper study, data lineage, and expert evaluation are not reproduced.

See `paper_alignment_matrix.md` and `blockers_and_approvals.md`.

No model loading, inference, training, Docker command, lab request, exploit action, download, commit, or push occurred during this implementation continuation.
