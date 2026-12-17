# Regression and static test results

## Targeted regression suite (final run after CSS, favicon and template changes)

Command:

```text
python -m pytest -q --tb=short --junitxml=reports/gui-browser-qa/evidence/pytest-regression.xml tests/unit/test_gui.py tests/unit/test_gui_remediation.py tests/unit/test_exploitdb_gui_integration.py tests/unit/test_cve_resolution.py tests/unit/test_capec_shared_api_contract.py tests/unit/test_d13_remediation.py tests/unit/test_gui_fresh_clone.py tests/unit/test_gui_fixture.py tests/unit/test_exploitdb_api.py tests/unit/test_exploitdb_integration.py tests/unit/test_capec_closure.py tests/unit/test_capec_data_integrity.py tests/unit/test_capec_legacy_frozen.py tests/unit/test_shared_capec_service.py tests/integration/test_capec_pipeline.py
```

Result: **375 passed, 0 failed, 0 errors, 0 skipped, 0 deselected** in 80.07s. JUnit XML and captured pytest output are included. Scope was 15 directly relevant files; this was not a full repository suite.

Included GUI, GUI remediation, ExploitDB GUI/integration/API, CVE resolution, D1.3 URL validation, CAPEC closure/data-integrity/frozen/shared-service/API contract, and CAPEC pipeline tests. `test_semantic_data_error_message_is_specific` ran as test-client evidence for GUI-12.

## Static checks

- Ruff check on GUI Python code, relevant tests and the D2 browser harness: passed (`All checks passed!`).
- `git diff --check`: passed with no whitespace errors. Git emitted only existing line-ending advisory warnings for dirty docs/gui-report-vi.md, gui/static/style.css, and gui/templates/index.html.
- Frontend source scan of the inspected GUI template/app files: no `innerHTML`, `Markup`, or Jinja `|safe` use found.
- Browser-run checks are recorded separately from pytest. No T5, Docker, full benchmark/training, exploit or external API was used.

Exact command/output files are in `evidence/`.
