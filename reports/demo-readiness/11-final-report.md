# D.3 final report

## Verdict: PARTIAL

The merge and CI state are verified; GUI/CLI rehearsal and focused tests passed. Seed-45 output split provenance is **PROVENANCE_UNVERIFIED**, and current historical docs still assert fixed-test membership without the required source split/evaluation manifest. D.3 records the discrepancy and safe wording without editing historical evaluation data or reports. Do not present seed-45 scores as test/generalization results until source provenance is recovered and owner-approved documentation correction is made.

## Environment and demo

- Repository: `Vuln2Action-Lab`; Windows PowerShell; Python 3.13.2.
- Browser: Chrome via Playwright CLI skill. Local URL `http://127.0.0.1:5000/`; bind was `127.0.0.1`. Generator and NVD lookup explicitly disabled.
- Browser scenarios actually run: initial page; Log4Shell; Struts; Spring4Shell; unknown CVE; invalid syntax; fake sample; description-only; forced short timeout then retry; mobile/tablet/laptop/desktop viewports; health endpoint. Screenshots A01–A13 are genuine browser captures.
- Requests observed: localhost page/static resources, six local analysis POSTs plus timeout/retry, and `/health`. Console: 0 errors, warnings or messages. No external request observed.
- CLI sample: `rule_based`, `SIMULATED`, five steps. Frozen artifact verifier: PASS, 14/14 hashes; underlying demo remains SIMULATED.
- T5: NOT RUN. Docker: NOT RUN locally. CI run #81 for target SHA succeeded remotely.

## Seed-45 conclusion

`eval_status.json` and `metrics.json` say `validation`; notebook source intends test rows but renames the file to `flow_validation.jsonl` and invokes `--split validation`. Predictions count to 1,549 unique CVEs. Source split bytes/version, membership assignments, saved notebook output and `eval_manifest.json` are absent. Hashes match README after CRLF normalization, which proves artifact content identity, not split provenance. Verdict: `PROVENANCE_UNVERIFIED`; preserve seed CLOSED and do not report metrics as test results.

## Tests and checks

- Command: `python -m pytest -q tests/unit/test_d13_remediation.py tests/unit/test_gui.py tests/unit/test_gui_remediation.py tests/unit/test_exploitdb_gui_integration.py tests/unit/test_cve_resolution.py tests/unit/test_cve_resolution_api.py --junitxml=reports/demo-readiness/evidence/pytest-d3-focused.xml`
- Result: **107 passed, 0 failed, 0 skipped, 0 deselected**, 39.88 s. Output and JUnit XML are in evidence.
- `python -m ruff check gui/app.py tests/unit/test_d13_remediation.py tests/unit/test_gui.py tests/unit/test_gui_remediation.py tests/unit/test_exploitdb_gui_integration.py tests/unit/test_cve_resolution.py tests/unit/test_cve_resolution_api.py`: passed.
- `python scripts/verify_demo_freeze.py`: PASS; 14 SHA entries verified; status SIMULATED.
- `git diff --check`: exit 0; source tree has no tracked changes. It does not inspect untracked report files; manifest hash verification covers those bytes.
- Remote CI run #81: Python 3.11, Python 3.12, Docker lab integration and teardown all succeeded for target merge SHA.

## Accessibility and visual limits

Keyboard first Tab reaches the visible skip link; labels, main landmark, title and polite request status were observed. At 390×844, document scroll width equaled viewport width (no horizontal overflow). 768×1024 and 1280×800 captures were also collected. No screen reader or automated WCAG scanner was used; color contrast was not formally measured. This is not a WCAG audit.

## Findings

- **High — seed-45 provenance:** unresolved source membership. Fix status: evidence-backed `PROVENANCE_UNVERIFIED`; owner must recover immutable source split and evaluation manifest before claiming test.
- **Medium — historical documentation:** evaluation README/registry call seed45 fixed-test while metadata says validation and artifact chain is incomplete. D.3 correction record is additive; existing text intentionally preserved. Owner approval needed for tracked documentation correction.
- **Low — GUI rehearsal coverage:** no simultaneous duplicate-submit race, no screen reader, no malicious URL injected into actual browser. URL hostile fixture coverage is test-client/unit level.

## Git and preservation

- Before D.3: clean `main` at `73cc7e6`; no staged/modified/untracked/deleted files. No active unrelated Codex/OpenCode writer identified.
- After D.3: branch and HEAD unchanged; no staged/modified/deleted tracked files. Only `reports/demo-readiness/` is newly untracked. Historical reports/data/code were not edited. `.playwright-cli/` pre-existed and was not changed.
- No commit, push, Docker, T5, training, seed rerun, exploit/PoC, live NVD or external scan.

## Manifest and next step

Manifest lists all D.3 report/evidence files except itself (self-hashing is not defined); hashes, byte sizes, timestamps and verification descriptions are verified after final writes. Project is **not ready to present seed-45 as test evidence**. Other offline reference/demo flows are ready for a carefully labeled rehearsal. Before a broader demo-readiness COMPLETE, recover source artifacts and approve a traceable correction to the existing evaluation README/registry. No further owner approval is needed for the report-only work completed here.
