# Environment discovery

## Runtime and entrypoint

- OS: Microsoft Windows 11 Home Single Language, version 10.0.26300 (Windows PowerShell).
- Python: 3.13.2; project declares Python 3.11+.
- Entrypoint: `python gui/app.py --port 5001`; loopback URL `http://127.0.0.1:5001/`.
- Port 5001 was free before each launch. The local app listened on `127.0.0.1`; no user service was reused.
- No `V2A_GUI_CHECKPOINT` was configured; server health reported `reference_only`, generator unavailable, 0 predictions and no T5 checkpoint. NVD live lookup remained disabled/absent. No model load/inference, Docker, external API or exploit/PoC execution occurred.
- Local data: retrieval benchmark JSON has 9 records; local reproduction fixture has three fake sample CVEs; CAPEC catalog has 615 records. The tested real CVEs resolve from local snapshot/benchmark data, not live NVD.
- ExploitDB local metadata is available. CVE-specific direct results are metadata only. Semantic metadata availability depends on CAPEC techniques; it is not evidence of exploit execution or verification.

## Browser tooling

- Real Chromium 158.0.8127.18, Playwright Python 1.65.1, headless isolated contexts. No user browser profile attached.
- `playwright-cli` skill/CLI was also used for live page snapshot, label-based submission, DOM evaluation, console inspection and before/after responsive capture.
- CLI initially found no browser sessions. Selenium and local npm Playwright were unavailable; no installs/downloads were attempted.
- Viewports are CSS emulation, not physical-device testing.
- The app server was stopped after each rehearsal. Final port check found no listener on 5001.

## Source/data boundaries

The local benchmark is a stored snapshot, not a live NVD response. `CVE-2024-0001` is a fake fixture and was treated as such. C-10 source URL values were held in a temporary test fixture and never navigated. No production/source dataset was changed.
