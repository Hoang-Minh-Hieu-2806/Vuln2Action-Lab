# Verification results — 2026-12-14

Repository: `main` at `b28f9ad44d1544bc6737ae1c70e2334b683a3ff2`. These are local results from this audit session; they do not describe GitHub CI or paper reproduction.

| Check | Status | Result |
|---|---|---|
| `python -m pytest -q` | PASS with skips | 363 passed, 6 skipped, 45.30s. Skips are opt-in Docker integration tests; Docker was not started. |
| `python -m pytest -q tests/unit/test_gui.py tests/unit/test_gui_fixture.py` | PASS | 15 passed, 30.84s. Includes generated/reference distinction, checkpoint path, PoC display, and unrelated PoC exclusion. |
| `python -m ruff check src api scripts tests evaluation gui` | PASS | “All checks passed!” |
| `python -m ruff format --check src api scripts tests evaluation gui` | PASS | 165 files already formatted. |
| `python -m compileall -q src/vuln2action api scripts tests evaluation gui` | PASS | Exit code 0. |
| CLI sample smoke (`--list-samples`, `--sample CVE-2024-0001 --json-only`) | PASS | Lists 3 SAMPLE/fake CVEs; output provider `rule_based`, result `SIMULATED`; no execution occurred. |
| Flask test-client smoke on checkout fixture, checkpoint explicitly disabled | PASS | `/health` 200, 3 CVEs; `/api/analyze` 200, CAPEC-591 selected, generation `unavailable` as expected. |
| `python scripts/verify_demo_freeze.py` | PASS | Frozen demo remains SIMULATED/rule_based; 14 SHA-256 entries verified. No artifact was changed. |
| `git diff --check` | PASS | No whitespace errors. |
| Dataset audit of full snapshot | NOT RUN | Current checkout has only the 3-CVE fixture; full data is external. No builder was run. |
| Docker lab / end-to-end exploit | NOT RUN | Deliberately not started in this audit. |
| T5 model inference | NOT RUN | Checkpoint weights exist, but no inference claim is made from this audit. |
| Kaggle / training / remote GitHub action | NOT RUN | No upload, training, push, commit, or external repository action. |

A first full-suite run before correcting the reference-flow iteration had 6 GUI failures; after root-cause fix and checkpoint provenance addition, the full suite above passed. This initial failure is retained here for an honest audit trail.

## Branch merge follow-up

After this test run, `origin/dev` was merged into `main` (merge commit `a63c558`). The merge adds resume3/resume4 protocol notebooks only; neither notebook was run. Their JSON was parsed and their code cells statically reviewed. The two notebooks were changed to refuse existing output/data paths rather than delete them, and now clone `main`. No Python application code changed after the 363-pass test run.
