# Image provenance verification and preservation audit ? 2026-12-18

Verdict: **BLOCKED_OWNER_EVIDENCE_REQUIRED**. Investigation/source checks passed, but image identity did not become verified.

| Verification | Actual result |
|---|---|
| First focused source/lock/preflight run | 52 passed |
| Final focused source/lock/preflight/review/E2E/GUI run | 110 passed, 0 skipped |
| Full suite | 939 passed, 6 skipped, 139.39 seconds |
| Ruff lint | Passed |
| Ruff format | Passed; 235 files already formatted |
| Compile checks | Passed |
| git diff --check | Passed; informational existing LF/CRLF notices only |
| Real static preflight | LAB_IMAGE_UNVERIFIED; Docker not invoked, runtime not verified |

Thirty new tests in `tests/unit/test_image_build_provenance.py` preserve and extend the prior 909-pass baseline. They cover missing Dockerfiles, unpinned/mutable/unresolved bases, missing/wrong Apache version, unspecified Python, absent required dependency locks, stdlib-only lock exemption, missing source provenance, incomplete build metadata, missing/mismatched digest, wrong platform, OCI index/child-manifest distinction, source/manifest mismatch, wrong artifact version/base, invalid timestamp, real recipe canary nondeterminism, and refusal to accept a declared-green lock with incomplete build evidence. Existing tests are retained; no assertion was weakened. Synthetic success fixtures are not trusted real images and always retain IMAGE_CONTENT_NOT_VERIFIED and EXECUTION_NOT_IMPLEMENTED.

The six skips remain the existing Docker integration opt-in tests. Full-suite subprocess execution explicitly disabled all three Docker/runtime opt-in variables and enabled Hugging Face/Transformers offline flags. No new skip was added, Docker command run or actual model inference/training performed. Existing execution tests continue to check the disabled endpoint; no runtime dispatcher, gate or action-review code was changed.

Commands: `python -m pytest -q -rs -p no:cacheprovider --basetemp=<fresh-short-temp-directory> --tb=short` for the complete suite; final focused paths were `test_image_build_provenance.py`, `test_lab_preflight.py`, `test_lab_readiness.py`, `test_blocker_resolution.py`, `test_e2e_pipeline.py`, `test_gui_action_reviews.py` under `tests/unit`. Quality commands covered `src api scripts tests evaluation gui` with Ruff lint/format, `src/vuln2action api scripts tests evaluation gui` with compileall, and `git diff --check`. Full/focused command outputs, exact quality commands/return codes and real static preflight are in `image_provenance_20261218T084309Z/`. An initial Ruff exception-type finding was corrected before the successful checks; no failed test was skipped or deleted.

## Changes in this phase

- Extended existing `labs/cve-2021-41773-apache/image-lock.json` with source identities/checksums and separate null artifact identities. All original fields, intended versions and blocker values remain intact.
- Extended existing `src/vuln2action/reproduction/lab_preflight.py` to report/check source/build evidence; this only strengthens static preflight and does not alter runtime authorization or dispatch.
- Added `src/vuln2action/reproduction/image_provenance.py`, a read-only source/declaration inspector. It uses installed Python/stdlib helpers and existing image-lock types, with no new dependency or executable build path.
- Added `tests/unit/test_image_build_provenance.py`.
- Created the four requested reports: `image_build_provenance.md`, `image_registry_verification.md`, `reproducible_build_assessment.md`, `image_owner_evidence_requirements.md`, plus this verification report and a fresh evidence directory.

No protected Dockerfile, Compose file, source canary mechanism, model checkpoint, GUI/review state implementation, runtime gate or previous report was modified. The initial dirty diff/status/hashes are retained in this phase's fresh directory. Only the lock and static-preflight paths differ from the session-start hashes; all other initially dirty/untracked paths remain byte-identical and none is missing. Details/counts and final HEAD are recorded in `phase_summary.json`.

Branch remains main; starting/final HEAD is 6989282cd3c29db61d1c71810e5433e707580a94. No stage, commit, push, reset, clean, stash, restore, rebase or amend occurred. HTTP requests were anonymous metadata GETs with credential discovery/redirects disabled; no token request or Docker operation was made. Registry responses are 404/401, not deletion evidence. Owner-only existing publication/build/version/platform evidence is still needed, and the targets' random build input prevents byte-identical reconstruction under the current recipe. No runtime verification is claimed.
