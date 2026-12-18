# E2E Test and Quality Report

## Final-state test run

- `python -m pytest -q` (final run): **832 passed, 6 skipped** in 109.42 seconds.
- The six skipped tests are Docker integration tests; Docker execution was not enabled.
- Focused E2E/review/preflight/GUI run: `python -m pytest -q tests/unit/test_pipeline_review.py tests/unit/test_lab_preflight.py tests/unit/test_e2e_pipeline.py tests/unit/test_gui.py`: **41 passed** in 21.17 seconds.
- Previous focused T5/E2E/GUI run after Resume6 binding: **61 passed** in 23.18 seconds.
- Earlier focused integration group: **102 passed** across E2E, T5, GUI, Apache lab unit, execution authorization, and saved-artifact tests.
- `ruff check src api scripts tests evaluation`: passed.
- `ruff format --check src api scripts tests evaluation`: passed (222 files already formatted).
- `ruff check` and `ruff format --check` on the modified GUI modules also passed.
- `python -m compileall -q src api scripts evaluation gui`: passed.
- `git diff --check`: passed; Git printed only line-ending normalization warnings for files using the repository's Windows checkout settings.

## Coverage added

- Resume6 manifest status, step, epoch, exact hashes, byte sizes, T5-base config, and tokenizer asset gate (using synthetic files/mocked hashes in unit tests; no weights loaded).
- One provider call and raw model-output preservation.
- Missing Exploit phase, malformed output, command-like review warning, and no fabricated phase.
- Direct ExploitDB metadata matches remain `is_verified_exploit=false`.
- Unique run evidence output and per-file SHA-256/size verification.
- Resource gate prevents generator invocation when memory is insufficient.
- Lab path traversal rejection.
- E2E mocked GUI route plus status/workflow/mapping/final-report endpoints.
- Approval API explicitly refuses execution while no adapter is implemented.
- Mapping review accepts only an EDB ID present in this run's verified mapping artifact, requires reviewer rationale, and stores an immutable event hash.
- Direct exact-CVE metadata and semantic similarity candidates have separate status labels and explicit UNKNOWN applicability fields; neither is promoted to verified.
- Feedback events preserve human-authored corrections as separate records, reject unsupported `LAB_VALIDATED` claims, verify hashes on read, and do not enter a training dataset.
- Static lab preflight checks networks, ports, host paths, privileges, limits, and digest-pinned image references without invoking Docker. The Apache configuration is blocked because its three service image references are local run tags rather than verified digests.
- Existing saved Resume6 route still loads the integrity-checked artifact and shows Exploit as missing.

## Not run

- No model weights were loaded; no new `model.generate()` call or live T5 inference occurred.
- No Docker command, container lifecycle, lab request, exploit, or integration test was run.
- No API/network, Kaggle, training, or GPU operation occurred.
- No browser screenshot or manual visual rehearsal was run.

## CI note

The previously observed GitHub CI run (#84) failed at Ruff formatting. CI-scoped local lint/format commands now pass on this working tree. The changes are uncommitted and were not pushed, so GitHub Actions has not rerun. A broader `ruff check .` also reports one import-order finding in the pre-existing report helper `reports/capec-shared-service/c41-verify-manifest.py`; that report directory is outside the CI Ruff targets. A full-repository `ruff format --check .` flags four existing files outside the CI targets: the Apache `validation/labctl.py` and three historical report/evidence scripts. Those files were not reformatted in this task.

## Lab-readiness engineering verification

- Focused readiness, preflight, E2E tests: **29 passed** (`python -m pytest -q tests/unit/test_lab_readiness.py tests/unit/test_lab_preflight.py tests/unit/test_e2e_pipeline.py`).
- Full suite: **852 passed, 6 skipped in 110.62 seconds** (`python -m pytest -q`). The six existing Docker integration tests remain disabled; no Docker daemon was required.
- `ruff check src api scripts tests evaluation`: passed.
- `ruff format --check src api scripts tests evaluation`: passed; 226 files formatted.
- `python -m compileall -q src gui`: passed.
- `git diff --check`: passed (existing Windows line-ending warnings only).
- Initial focused collection failed from an import-edit defect; corrected and rerun successfully. No test was weakened or deleted.
- Tests cover digest format/missing/placeholder values, source/version/Compose mismatches, action field/target injection, binding/expiry, and readiness evidence tampering/no overwrite. Persisted approval UX and real runtime handler behavior are not implemented or tested.
