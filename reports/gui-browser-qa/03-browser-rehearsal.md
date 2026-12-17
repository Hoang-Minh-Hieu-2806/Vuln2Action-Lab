# Browser rehearsal results

Browser: headless Chromium 158.0.8127.18 through Playwright Python 1.65.1, plus an isolated `playwright-cli` session. URL: `http://127.0.0.1:5001/`. Server bound only to loopback and was stopped after use. Screenshot filenames identify scenario and viewport. Full records and request summaries are in `evidence/browser-rehearsal-summary.json`; live CLI snapshots are in `evidence/playwright-cli-*.yml`.

| ID | Input | Result | Evidence / notes |
|---|---|---|---|
| C-01 | Initial page | PASS after fixes | Heading/form/labels present; no result before input. Favicon route added after CLI first observed a 404; CLI recheck had zero console errors. Initial viewport screenshots: desktop, laptop, tablet, mobile. |
| C-02 | CVE-2021-44228 | PASS | HTTP 200; local retrieval benchmark snapshot; CAPEC prediction and direct ExploitDB metadata match are labeled. Scores say not probability/confidence; `is_verified_exploit false`. Four viewport result screenshots. |
| C-03 | CVE-2017-5638 | PASS | HTTP 200; local benchmark record; direct metadata match (metadata-only), CAPEC `MAPPING_UNAVAILABLE`/no candidates shown clearly; not a successful mapping. |
| C-04 | CVE-2022-22965 | PASS | HTTP 200; local benchmark record; direct status `NO_MATCH`, CAPEC unavailable; no fabricated result. |
| C-05 | CVE-2099-12345 | PASS | In-page `NOT_IN_LOCAL_DATASET`; no record/mapping; value remains in input. |
| C-06 | NOT-A-CVE | PASS | In-page `INVALID_CVE_ID`; input retained; no stale result shown. |
| C-07 | Benign description-only text (683 chars) | PASS | `UNVERIFIED DESCRIPTION`; direct status `NOT_APPLICABLE`; scores disclaimed; no CVE ID invented. |
| C-08 | Reference-only generator | PASS | UI says T5 unavailable/reference-only; no generated-flow heading. Server health had no checkpoint, generator unavailable. |
| C-09 | CVE-2024-0001 local fixture | PASS | Explicit `SAMPLE / FAKE DATA`; direct `NO_MATCH`, not presented as global absence; semantic candidates marked unverified. |
| C-10 | Unsafe URLs in isolated fixture | PASS | 6 fixture rows/neutral fallbacks, no unsafe href, safe HTTPS href with `noopener noreferrer`, raw snippet sentinel absent. Values were not navigated. |
| C-11 | Repeated request | PASS | During delayed request button disabled and `aria-busy=true`; second submit rejected while one fetch existed; second distinct request replaced prior result. |
| C-12 | Timeout and retry | PASS | Browser-only timeout adjusted to 800ms; loopback POST delayed 2.5s; timeout announced, CVE retained, button restored; retry HTTP 200. One expected `net::ERR_ABORTED`. |

All CVE “real record” results above are local benchmark snapshots, not live NVD verification. ExploitDB direct matches are metadata evidence only. No exploit or PoC was run; no model was loaded; no claim of successful exploitation was displayed or inferred.

A first pass exposed a mobile result overflow (390px viewport, 634px document width); see remediation log. Final browser runs after the CSS correction reported no horizontal overflow at any tested viewport.
