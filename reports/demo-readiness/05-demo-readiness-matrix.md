# Demo readiness matrix

| Scenario | Result | Evidence / limits |
|---|---|---|
| A — offline reference-only GUI | **RAN** at `http://127.0.0.1:5000/`; explicit disabled generator and NVD lookup. `/health` returned 200 and `generator=disabled`. | A11 initial, A02 Log4Shell, A05 Struts, A06 Spring4Shell, A03 unknown, A04 invalid, A07 fake, A13 description-only. Browser is Playwright CLI with Chrome. |
| A — unknown and invalid input | **PASS**; clear `NOT_IN_LOCAL_DATASET` / `INVALID_CVE_ID`, input preserved, no stale result section. | A03–A04; same browser session. |
| A — fake sample | **PASS**; `CVE-2024-0001` explicitly labeled `SAMPLE / FAKE DATA`, record source shown as local reproduction fixture. | A07. Do not call sample a real vulnerability. |
| A — CAPEC and ExploitDB | **PASS with limits**; Log4Shell has CWE-linked CAPEC rank and direct/semantic metadata. Struts exact direct metadata matches, but no CAPEC-selected flow. Spring4Shell direct no-match is distinguished from error. | A02, A05, A06. No PoC opened; similarity score presented as not probability. |
| A — source URL security / raw PoC | **Test-client verified, not browser-injected**; D.1.3 `test_d13_remediation.py` renders hostile source URL fixtures and verifies only valid HTTP(S) anchors. Browser pages display policy that raw PoC is withheld. | Included in focused 107 test run. No dangerous URL was clicked or run. No separate malicious fixture was injected into browser runtime. |
| A — repeat submit / stale output | **PASS for sequential valid→unknown transition**; old results do not persist after unknown request. Duplicate while pending not separately raced. | Browser network list shows distinct POSTs; A03. |
| A — timeout and retry | **PARTIAL rehearsal**; test timeout reduced in-page to 5 ms; user-facing timeout appeared, form/input became available, retry with benign description completed. | A12–A13. This is a deliberately forced local timeout, not a network outage. Browser recorded first request aborted; server log later completed local request. |
| A — no external request | **PASS for observed browser session**; requests were localhost page/static files, `/analyze`, and `/health`. Console: 0 messages, 0 errors/warnings. | Playwright request list and console output were reviewed; no requests to NVD/ExploitDB/source links. |
| B — T5 generated GUI | **NOT_RUN by design**; no T5 constructor/load/inference. | Checkpoint existence does not establish safe or validated model output. This phase prohibits inference. |
| C — CLI | **RAN**; `vuln2action --list-samples`, then `vuln2action --sample CVE-2024-0001 --json-only`. | Exact output in evidence. Provider `rule_based`, result `SIMULATED`, five steps; not Docker. |
| D — Docker lab | **NOT_RUN locally**. | Remote GitHub Actions run #81 for this SHA passed Docker lab integration and teardown. CI is not local runtime verification. |

Server listened only on loopback, and was stopped by the audit. No external requests, exploit/PoC, Docker, NVD live lookup, or generated model execution occurred.
