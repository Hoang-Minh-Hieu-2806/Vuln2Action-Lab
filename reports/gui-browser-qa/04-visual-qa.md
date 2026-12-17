# Visual QA

## Viewport observations

| CSS viewport | Initial document width / height | Log4Shell result width / height | Overflow after fix | Observation |
|---|---:|---:|---|---|
| 1440x900 | 1440 / 900 | 1440 / 7751 | No | Content aligned; long result is naturally scrollable. |
| 1280x800 | 1280 / 877 | 1280 / 7751 | No | No horizontal scroll; page extends below viewport. |
| 768x1024 | 768 / 1024 | 768 / 9032 | No | One-column cards and wrapped metadata. |
| 390x844 | 390 / 1144 | 390 / 15729 | No | Long single-column output; requires substantial vertical scrolling. |

The mobile overflow before remediation was measured at 634px document width for a 390px viewport. The affected content was long metadata URLs/hashes and identifiers in the result area. A one-rule CSS fix restored document width to 390px. `C02-log4shell-mobile-before-wrap-reproduced-390x844.png` recreates the original style state by overriding `overflow-wrap` in the live browser; it is labeled as a reproduced baseline. `...after-wrap...png` and final full-page screenshot show the fixed state.

## Visual inspection

- Form labels, input, action button and example buttons remain visible and usable.
- Long CAPEC titles/descriptions, provenance, and ExploitDB metadata wrap after the fix. Cards remain within the viewport.
- Result pages are very tall (up to 15,729 CSS px for C-02 mobile) and dense; this is a usability consideration, not content clipping after the fix.
- Error state C-06 preserves the invalid input and has a visible error message. Loading and timeout states remain visible.
- The source URL fixture uses neutral fallback text for invalid values; one valid HTTPS source remains clickable.
- No physical devices were used. All viewports are Playwright CSS emulation.

## Findings

- D2-VIS-01, Medium, `gui/static/style.css` `.result`: mobile horizontal overflow fixed and browser-regression checked.
- D2-VIS-02, Low, page `<head>`/static assets: missing favicon caused an actual `/favicon.ico` 404 under CLI Chromium. Fixed by declaring a small local SVG favicon; post-fix CLI console had no errors.
- No other reproducible visual defect found in inspected states.
