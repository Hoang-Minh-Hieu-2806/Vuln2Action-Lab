# Browser test plan

Evidence classes are separated: static source inspection, unit/regression tests, Flask test-client fixtures, actual Chromium interaction, screenshot inspection, and manual observations. Test-client output is never labeled as browser evidence.

## Browser and selectors

Use Playwright Python with already installed Chromium, isolated in-memory context, localhost-only traffic, and no user browser profile. The `playwright-cli` skill was additionally used against the real local server. Prefer accessible labels/roles, then stable IDs. D2 screenshots and logs are stored only under this report; CLI’s timestamped operational snapshots were preserved in the pre-existing ignored `.playwright-cli` directory.

## Scenario plan

| ID | Input/action | Expected behavior | Browser evidence | Limits |
|---|---|---|---|---|
| C-01 | Open `/` | Form, labels, heading, assets load; no model initialization | Four initial viewport screenshots; DOM and CLI console | Health/config, not speed, establishes reference-only mode |
| C-02 | `CVE-2021-44228` | Local benchmark provenance; CAPEC and ExploitDB evidence labeled correctly | Full result screenshots at four viewports | No live NVD lookup |
| C-03 | `CVE-2017-5638` | Honest CAPEC unavailable/direct metadata match state | Full screenshot | Local snapshot only |
| C-04 | `CVE-2022-22965` | No fabricated direct match; distinguish no-match from mapping error | Full screenshot | No global “no exploit exists” claim |
| C-05 | `CVE-2099-12345` | Not in local dataset, no fabricated mapping, input retained | Screenshot and DOM summary | No live NVD fallback |
| C-06 | `NOT-A-CVE` | Validation error, retained input, no stale result | Screenshot and DOM summary | GUI’s current response status is in-page result, not HTTP 4xx |
| C-07 | Benign description-only sentence | Explicitly unverified user description; no CVE identity invented | Full screenshot and DOM summary | Candidate output remains heuristic |
| C-08 | Reference-only generator state | Generation unavailable; no generated flow claim | Screenshot and health/config | No T5 used |
| C-09 | Fake local sample with direct no-match | No-match separate from error; fake sample labeled; semantic candidate not verified | Screenshot and status attrs | Says nothing about global ExploitDB coverage |
| C-10 | Malicious source URL fixture | Unsafe URL not clickable; neutral fallback; valid HTTPS remains link; snippets withheld | Flask test-client fixture HTML rendered in real Chromium, screenshot and DOM attrs | No unsafe link navigated; fixture does not alter data |
| C-11 | Submit two requests in sequence | Pending state and duplicate gate; new result replaces old; inputs usable | Browser screenshots and DOM | First response delayed inside page via bounded fetch wrapper |
| C-12 | Delay a local POST to exceed browser timeout | Timeout visible, input retained, controls restored, retry works | Browser screenshot/DOM and local route records | DOM timeout set to 800ms; one local POST held for 2.5s |

## Visual/accessibility/console checks

Desktop 1440x900, laptop 1280x800, tablet-like 768x1024 and mobile-like 390x844 CSS viewports. Check initial and long result layouts for overflow, wrap and controls. Practical accessibility review covers title, landmarks, labels, skip-link keyboard focus, visible focus, status/error announcements, and computed colors. This is not a full WCAG audit; no screen reader or axe-like scanner was used.

Collect console/request failures and ensure no external requests. C-12’s aborted request is expected and local. Dangerous URLs are never opened.
