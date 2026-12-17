# Test results

## Focused D.1.3 tests

- Command: `python -m pytest tests/unit/test_d13_remediation.py -q --tb=short`
- Result: **47 passed, 0 failed, 0 errors, 0 skipped, 0 deselected**
- JUnit: `evidence/00-focused.xml`
- Console: `evidence/00-focused.txt`

Coverage includes status-filtered/default candidate pools, the CAPEC-5
regression fixture, unmapped and multiple/duplicate CWEs, deterministic pool
order, shared normalization, Flask/FastAPI parity, and actual rendered HTML
for safe/unsafe source URL values.

## Required regression suites

Command targets all 14 files below in one run. Result: **388 passed,
0 failed, 0 errors, 0 skipped, 0 deselected**.

- `tests/unit/test_capec_closure.py`
- `tests/unit/test_capec_data_integrity.py`
- `tests/unit/test_capec_legacy_frozen.py`
- `tests/unit/test_capec_shared_api_contract.py`
- `tests/unit/test_shared_capec_service.py`
- `tests/unit/test_cve_resolution.py`
- `tests/unit/test_exploitdb_api.py`
- `tests/unit/test_exploitdb_integration.py`
- `tests/unit/test_exploitdb_gui_integration.py`
- `tests/unit/test_gui.py`
- `tests/unit/test_gui_remediation.py`
- `tests/unit/test_capec_mapping.py`
- `tests/integration/test_capec_pipeline.py`
- `tests/unit/test_d13_remediation.py`

The exact command (with the unique OS temporary directory redacted to avoid
recording a local username/path) and output are in
`evidence/01-regression.txt`; JUnit is in `evidence/01-regression.xml`.

## Static checks

- Ruff check on changed Python files and the listed relevant test files:
  **passed**. No `ruff format` command was run.
- `git diff --check`: **passed**, exit code 0. Git emitted line-ending
  advisory notices for the pre-existing dirty documentation/CSS/template
  files; no whitespace error was reported.
- GUI source scan: no `innerHTML`, `Markup`, or Jinja `|safe` occurrence.

Evidence files: `evidence/02-ruff-check.txt`,
`evidence/03-diff-check.txt`, and `evidence/04-security-static.txt`.

## Scope limits

This was a targeted regression run, not the entire repository suite. No real
browser, Docker, external API, T5 checkpoint/inference, model training,
benchmark, exploit, or PoC was run.

