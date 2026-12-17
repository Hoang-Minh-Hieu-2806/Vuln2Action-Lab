# Remediation log

## D2-VIS-01 — mobile result horizontal overflow

- Severity: Medium.
- Reproduction: submit `CVE-2021-44228`, resize Chromium to 390x844, measure `document.documentElement.scrollWidth`.
- Before: viewport 390 CSS px; document/body width 634 CSS px. Long metadata URLs/hashes and other unbroken values in `.result` caused overflow.
- Root cause: result text could contain long strings without break opportunities; local CSS already handled some candidate/provenance fields but not all result prose.
- Fix: add `.result { overflow-wrap: anywhere; }` in `gui/static/style.css`. This preserves text and changes only line wrapping.
- Test: Playwright harness now records C-02 result width/height at all four viewports and checks no overflow. CLI recheck at 390 reports document/body width 390. Full-page after screenshot and before-state screenshot (the latter recreates original CSS via a browser style override) are retained.
- Status: FIXED; regression browser-verified.

## D2-VIS-02 — favicon 404

- Severity: Low.
- Reproduction: actual CLI Chromium first load requested `/favicon.ico`, returning 404 and a console resource error.
- Fix: add a small local `gui/static/favicon.svg` and link it in the template head. No external asset or network dependency.
- Test: re-opened with `playwright-cli`; console had zero messages. Browser harness and final regression suite run after the change.
- Status: FIXED.

## Harness/evidence handling

An early harness iteration had a Playwright sync API timeout and was interrupted by sending Ctrl-C to that task’s own session. A later browser attempt found the already-stopped server and returned `ERR_CONNECTION_REFUSED`; the local server was restarted and the final run passed. These were harness lifecycle issues, not application failures. Screenshots initially masked local source-path text with Playwright’s default magenta; the harness was changed to use a white mask and all final screenshots were regenerated. The final report identifies a reconstructed before-state image rather than presenting it as an unmodified historical capture.

During CLI snapshot output, two snapshots were accidentally written to `Desktop\reports\gui-browser-qa\evidence` and `Desktop\gui-browser-qa\evidence` due a relative path. Those original copies were preserved; needed copies were added under this report. They are outside the repository and do not affect Git status.

No other application code, dataset, model, API, or historical report was changed by D.2.
