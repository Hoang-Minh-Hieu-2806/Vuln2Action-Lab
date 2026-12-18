# Blockers and required approvals

## Blocking items

1. **Fresh Resume6 inference is blocked by current RAM.** The final preflight measured 3,803,336,704 bytes available, less than the 4 GiB pre-load gate. No attempt was made to load weights. Use an approved host/runtime with sufficient RAM or GPU memory; do not bypass the gate.
2. **Apache image identity is unverified.** `inspect_lab_preflight("cve-2021-41773-apache")` returns `LAB_IMAGE_UNVERIFIED`: vulnerable, patched, and verifier service image references are local per-run tags rather than immutable final image digests. The required build base-image variables are inputs, not proof of resulting image identities.
3. **No fixed action adapter exists.** Model text remains untrusted prose. Mapping to a bounded, named, typed action requires security review and must not forward text to a shell or arbitrary URL.
4. **No runtime lab verification exists.** Internal network, health, target versions, synthetic canary contrast, cleanup, logs, and evidence have not been checked in a running Docker environment.
5. **Workflow completeness/quality is not established.** Verified saved P3.3 output lacks Exploit. No semantic correctness or CVE relevance evaluation has been performed.
6. **Mapping review is a local evidence feature, not expert validation.** It records rationale and immutable hashes; no domain expert review has occurred. Direct metadata and semantic candidates are not proof of applicability.
7. **Feedback is not a curated training dataset.** Human feedback events are isolated and marked `NOT_EXPORTED`; group splitting/leakage checks and retraining are not wired.
8. **Paper fidelity is partial.** Full paper PDF and original training/evaluation dataset are not in the repository. Publisher preview and the local reproduction contract support architecture alignment only; exact scientific reproduction is not established.

## Required approvals before runtime

- Approve a specific adequately provisioned inference environment for one fresh Resume6 generation, after the exact runtime and checkpoint gate are reviewed.
- Provide/approve immutable source image references and resulting final image digests for all Apache lab services.
- Review and approve any finite action adapter and the exact action IDs/parameters it can execute. Keep arbitrary workflow text non-executable.
- Separately approve Docker image build/pull if needed, then one isolated lab run. Confirm no public ports, internal network, run ownership, limits, timeouts, evidence directory, and teardown plan first.
- Approve expert-review protocol and governance before feedback can be treated as evaluation or exported for training.

## Current execution boundary

No Docker command, container lifecycle, verifier request, exploit action, model loading, fresh inference, training, Kaggle execution, external download, commit, or push was performed by this continuation. The only lab check was static parsing of repository YAML/configuration.

## Lab readiness continuation

Image lock and exact Compose consistency checks now exist, but all three immutable final digests remain unavailable. Fixed metadata-action proposals and expiry/hash-bound approval validation exist as a non-executing policy module. Persisted proposal approval routes and runtime dispatch remain incomplete; no approval can enable execution. Readiness bundles are written exclusively per new E2E run and reject hash/path tampering.

Next approval must name read-only Docker daemon checks explicitly if requested (for example image inspect and daemon version); none was performed. Image pull/build/start still requires separate approval after immutable identities and review are complete. No new runtime approval is requested by this implementation report.


## 2026-12-18 blocker-resolution continuation ? authoritative current status

Final verdict: **BLOCKED_EXTERNAL_IMAGE_VERIFICATION**. Earlier sections are historical evidence. The persistent review blocker is implemented and verified under the configured local-owner policy: durable chained proposal/decision events, exact request/parameter/target/workflow/registry bindings, expiry/invalidation, concurrent-write controls, persisted GUI reloads, shared E2E static validation and review evidence export. See [persistent_action_review.md](persistent_action_review.md).

Remaining technical blockers are the missing final derivative registry identities/manifests and selected platforms for vulnerable, patched and verifier, plus an unspecified exact Python release for verifier. Apache intent stays 2.4.49 and 2.4.51. No digest is supplied or fabricated. Anonymous public registry metadata access through the available web tool failed for all three; absence/removal is not established. See [image_identity_resolution.md](image_identity_resolution.md).

A human must identify/verify trusted existing final derivative publications, exact intended software/base correspondence, raw manifest digest/media type and selected OS/architecture; choose the verifier's exact Python release; then review immutable Compose alignment. No approval is needed for further read-only source investigation. Acquisition/build/publish/runtime actions require a separately authorized phase and were not performed here. A typed action approval never grants those operations. Local reviewer identity is configured rather than remotely authenticated; event checksums are not signatures or protection from an owner rewriting the entire audit history.

Current actual lab status: LAB_IMAGE_UNVERIFIED; overall static readiness cannot be complete. Both images and reviews missing gives BLOCKED_BOTH; a valid persisted review still leaves BLOCKED_IMAGE_IDENTITY. Execution remains EXECUTION_NOT_IMPLEMENTED. Full suite: 909 passed, 6 existing Docker opt-in skips; focused: 95 passed. Ruff/compile/diff checks passed. No Docker command, image pull/build, container/network lifecycle, exploit action, model inference/training, staging, commit or push occurred.

## 2026-12-18 owner-evidence intake continuation — current phase

The local versioned owner-evidence intake is implemented with strict offline source/manifest consistency checks, append-only hash-chained storage, duplicate/conflict rejection, run-scoped export and preflight reload. No owner packet was imported. The three actual images remain at `NO_EVIDENCE` and require independent registry/build/version evidence; all final/base digests and selected platforms remain unknown. See [updated blockers](updated_blockers_and_approvals.md), [schema](owner_evidence_schema.md), [intake](owner_evidence_intake.md), [levels](image_provenance_verification_levels.md) and [canary assessment](reproducibility_improvements.md). Earlier counts above are historical.

Final phase tests: 54 focused passed; 961 full passed, 6 skipped. The repository's configured CI Ruff lint/format gate (`src api scripts tests evaluation`), additional `src gui scripts tests` gate, compile and diff checks passed. A broader optional `ruff check .` still finds one unrelated pre-existing report script import-order issue; `ruff format --check .` still flags four untouched legacy scripts (including `validation/labctl.py`). These files were not changed. No Docker command, pull/build/container, exploit, model inference/training, runtime-gate change, stage, commit or push occurred. Execution remains `EXECUTION_NOT_IMPLEMENTED`.
