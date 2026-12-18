# Owner evidence integration — implementation and verification report

**Verdict: OWNER_EVIDENCE_INTAKE_READY. Image identity remains blocked.** Date: 2026-12-18 UTC. Repository `main`, starting/final HEAD `6989282cd3c29db61d1c71810e5433e707580a94`. No commit or push. The prior dirty working tree was preserved. The previous image lock is byte-identical to its recorded SHA-256 `af8bea88163c538a227b7a0692356db20b1528438d6f8f1d1a24d77c5ded8565`. Of 30 prior phase evidence entries, none is missing and only `lab_preflight.py` changed in this phase. Existing source/build reports were not overwritten.

## Files changed in this phase

| Type | File | Purpose |
|---|---|---|
| Modified existing dirty file | `.gitignore` | Ignore new local intake store outside Docker build context |
| Modified pre-existing untracked file | `src/vuln2action/reproduction/lab_preflight.py` | Reload per-image owner evidence, report missing level, fail closed |
| New | `src/vuln2action/reproduction/owner_evidence.py` | Strict v1 model, offline cross-checks, append-only local store, CLI and run-scoped export |
| New | `labs/cve-2021-41773-apache/owner-evidence.schema.json` | Generated JSON Schema Draft 2020-12 |
| New | `tests/unit/test_owner_evidence.py` | Temporary synthetic manifest and persistence tests |
| New | `reports/e2e_completion/owner_evidence_sample.FICTIONAL.json` | Explicitly invalid replacement template |
| New | `reports/e2e_completion/owner_evidence_schema.md`, `owner_evidence_intake.md`, `image_provenance_verification_levels.md`, `reproducibility_improvements.md`, `updated_blockers_and_approvals.md`, this report | Owner guidance and evidence boundary |
| Appended pre-existing untracked report | `reports/e2e_completion/blockers_and_approvals.md` | Current-phase addendum; historical content preserved |

The lock is intentionally unchanged. It still has null final digests, digest types, architectures, base digests and registry proof. No source/version selection changed. The new store defaults to `labs/.owner_evidence/cve-2021-41773-apache/`; that path is outside the lab Compose build context, is git-ignored and is empty/absent in the real repo. No owner evidence was imported. The CLI `status` operation returned `NO_EVIDENCE`, `OWNER_EVIDENCE_MISSING`, required `INDEPENDENTLY_CORROBORATED` and `EXECUTION_NOT_IMPLEMENTED` for all three services. Static preflight returned `LAB_IMAGE_UNVERIFIED`, `docker_invoked: false`, `runtime_status: NOT_RUN`.

## Checks implemented

- Strict evidence schema v1 using Pydantic, unknown-field/secret/duplicate-JSON-key rejection and timezone-aware timestamps. Source Dockerfile and copied-file hashes are rechecked against working bytes and the lock. Claimed source commit may be the locally recorded last-change commit or inspected HEAD; neither is treated as original-build proof.
- Exact service/repository mapping, Linux platform syntax, OCI/Docker media-type separation, SHA-256 of raw supplied top manifest, selected index descriptor or single-platform config descriptor, immutable official-library base syntax/digest and current Compose argument mapping.
- Apache target Dockerfile's base `ARG` to `FROM` and expected-version argument consumption; claims must keep 2.4.49 and 2.4.51. Identical claimed Apache base digests across the two variants are rejected. Actual binary contents, base version and published build are still unverified.
- Verifier source imports only Python stdlib and requires Python 3.9+ syntax; no exact release is selected. Missing observed release is reported. The owner must provide independent exact version/base evidence.
- Optional CI and cryptographic sections are cross-checked for subject/source/base/arguments and digest, but remain owner-supplied claims. Intake never promotes them to verified levels or updates the image lock. An independent verifier is still required.
- Each accepted packet is normalized and hashed, then appended with an event ID, sequence, prior hash and record integrity hash. Duplicate/conflicting packets, corrupt or interrupted writes fail closed. Store reload recomputes verification against current source. Export is new and run-scoped.

## Test and quality evidence

| Gate | Result |
|---|---|
| Focused: owner intake + build provenance + lab preflight | **54 passed** |
| Full `python -m pytest -q`, Docker/real execution opt-ins explicitly `0`, Hugging Face/Transformers offline `1` | **961 passed, 6 skipped** (116.36 s) |
| CI lint: `python -m ruff check src api scripts tests evaluation` | Passed |
| CI format: `python -m ruff format --check src api scripts tests evaluation` | Passed, 234 files formatted |
| Additional app lint/format: `src gui scripts tests` | Passed, 213 files formatted |
| `python -m compileall -q src gui scripts labs/cve-2021-41773-apache/validation tests` | Passed |
| `git diff --check` | Passed; only pre-existing LF/CRLF notices |
| Optional broader `ruff check .` / `ruff format --check .` | One untouched report-script import-order issue / four untouched legacy files require formatting; excluded from CI gate and left intact |

The test suite's six skips are the pre-existing Docker integration opt-ins. Tests use synthetic JSON and temporary filesystem state; no Docker, registry image acquisition, container, exploit or model inference was invoked. No final manifest was fetched or cryptographic signature verified in this phase. The execution endpoint was not changed and remains `EXECUTION_NOT_IMPLEMENTED`.

## Unresolved evidence and owner decisions

For each of the three images, provide an actual registry/artifact location, raw final manifest bytes and selected platform manifest/config, base digest and authenticated base version, original build source/arguments/builder/time, and digest-bound observed Apache or Python version. The two Apache variants need distinct, version-correct bases. The owner must select the verifier's exact Python patch release and platform. If signed provenance exists, supply the attestation and a verification result against a preselected trusted publisher. A raw owner JSON assertion, a well-formed digest, source Dockerfile, build log or signature-reference string alone cannot close the blocker. See [owner evidence requirements](image_owner_evidence_requirements.md).

Any new build, publish, image acquisition, canary relocation, container startup or runtime verification is outside this phase and requires separate authorization. Static readiness remains blocked until trusted evidence is independently corroborated and the image lock/Compose are reviewed for exact immutable references. No execution-success or CVE-reproduction claim is made.
