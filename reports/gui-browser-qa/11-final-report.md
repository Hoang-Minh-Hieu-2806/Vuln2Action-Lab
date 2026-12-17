# D.2 final report

## A. Executive verdict

**COMPLETE** for the supported D.2 GUI/browser scope, with GUI-11 explicitly not tested because its local prediction artifact is absent. The real GUI was exercised in Chromium, two reproduced presentation defects were fixed and rechecked, and the targeted regression suite passed. This does not establish deployment readiness or full WCAG compliance.

## B. Environment

- Windows 11 Home Single Language, build 26300; Python 3.13.2.
- Chromium 158.0.8127.18, Playwright Python 1.65.1 and `playwright-cli` skill/CLI.
- Flask GUI started with `python gui/app.py --port 5001`, bound to `127.0.0.1:5001`, default reference-only, no checkpoint, no T5, no live NVD.
- Local retrieval/reproduction snapshots only. No Docker, external network, training, exploit or PoC execution.

## C. Scenario matrix

| ID | Outcome | Evidence |
|---|---|---|
| C-01 | PASS after favicon fix | Initial screenshots/DOM; post-fix CLI console clean |
| C-02 | PASS | Local benchmark provenance, CAPEC, metadata-only direct match, not-probability and not-verified wording; four result viewport captures |
| C-03 | PASS | Local benchmark, direct metadata match, CAPEC unavailable correctly distinguished |
| C-04 | PASS | Local benchmark, direct `NO_MATCH`, CAPEC unavailable; no fabricated result |
| C-05 | PASS | `NOT_IN_LOCAL_DATASET`, no invented record, input preserved |
| C-06 | PASS | `INVALID_CVE_ID`, input preserved, page usable |
| C-07 | PASS | Unverified description-only, no CVE identity invented |
| C-08 | PASS | Reference-only generation unavailable; no generated flow |
| C-09 | PASS | Fake sample clearly labeled; direct no-match distinct from error |
| C-10 | PASS | Unsafe source values have no href; HTTPS retained; no raw snippet; no dangerous link clicked |
| C-11 | PASS | Loading, duplicate prevention and result replacement observed |
| C-12 | PASS | Bounded timeout, input retention, controls restored and retry succeeded |

## D. Visual QA

At 1440x900, 1280x800, 768x1024 and 390x844, the final C-02 result has no horizontal overflow. Initial form also fit at all sizes. The 390px result is 15,729px tall and requires extensive scrolling. The initial 634px overflow was fixed with `.result { overflow-wrap: anywhere; }`. Missing favicon 404 was fixed with a local SVG/favicon link.

## E. Accessibility

Verified title, main/header landmarks, input labels, action name, skip link, keyboard focus outline, visible loading/error states, and live-region/busy hooks. Contrast ratios, full focus order, screen-reader announcements and WCAG conformance were not tested. No screen reader was used.

## F. Browser console/network

Final Python rehearsal had 0 console messages and 0 external requests. The single failed local request is the expected C-12 `POST /analyze` timeout abort; retry succeeded. Playwright CLI initially found a favicon 404, then post-fix console had zero messages. All application requests stayed on loopback.

## G. GUI-01…GUI-13

Matrix completed in `07-gui-01-to-13-matrix.md`: GUI-01…GUI-10 and GUI-13 verified in browser; GUI-12 verified through test-client regression; GUI-11 not tested because predictions artifact is absent.

## H. Remediation

Changed by D.2: one wrap rule in `gui/static/style.css`; favicon link in `gui/templates/index.html`; new `gui/static/favicon.svg`; additive reports/evidence under this directory. No ranking/mapping/model/data changes.

## I. Regression

15 targeted files: **375 passed, 0 failed, 0 errors, 0 skipped, 0 deselected** in 80.07s. Ruff passed. `git diff --check` passed; only existing CRLF/LF advisory warnings were emitted. This is not full-repository validation.

## J. Repository integrity

- Branch `main`; HEAD `21c135e7aa23a921cffc885806196763c3fb656b`; parent `74d7dffe1cf9c33ef7490e990d95e75ae6ab526e`.
- No staged or deleted files; no commit/push/reset/clean/stash/checkout.
- Existing D1/D1.2/D1.3 dirty files and untracked artifacts were preserved. D2 changes include the two GUI presentation fixes above and new `reports/gui-browser-qa/` files.
- No historical phase report was overwritten. GUI server/browser sessions were closed; port 5001 was free at final check.

## K. Evidence integrity

`manifest.json` lists each report/evidence file with SHA-256, description, evidence type, timestamp, and scenario/test ID. All entries were verified after final writes. The manifest’s own SHA-256 is recorded in `evidence/manifest-verification.txt` because a manifest cannot include its own stable hash.

## L. Remaining limitations

- GUI-11’s precomputed Word2Vec prediction branch was not exercised (no local prediction artifact).
- No screen reader, formal WCAG audit, physical-device test, live NVD lookup, T5, Docker, or external service was used.
- Local CVE records are benchmark snapshots, not current NVD records. ExploitDB is metadata only. Similarity scores are not probabilities; no exploit was verified/executed.
- The 15-file regression subset is targeted, not the full repository suite.

## M. Next phase

Ready for D.3 demo-preparation work within the same local/reference-only boundaries. Keep the GUI-11 limitation visible; do not describe this as deployment or exploit-readiness evidence.
