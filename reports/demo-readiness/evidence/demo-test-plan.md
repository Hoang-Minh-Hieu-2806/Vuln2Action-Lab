# D.3 Demo Test Plan (created before browser interaction)

## Environment guard

- Repository HEAD must be `73cc7e6fd26a8173082ce1390f9d3850d9853f73` and `main` must be clean.
- No other Codex/OpenCode session or local GUI server may be writing/running.
- Use `create_app(enable_generation=False, enable_nvd_lookup=False)` and bind only `127.0.0.1:5000`.
- Do not open or execute source URLs, PoCs, exploit code, Docker, T5, or external APIs.

## Evidence categories

| Category | Method | Claims allowed |
|---|---|---|
| Source inspection | Read code/docs | `VERIFIED IN SOURCE` only |
| Existing tests | Focused pytest on this checkout | `UNIT TESTED` / `INTEGRATION TESTED` |
| GitHub Actions | Query run tied to exact HEAD | `CI VERIFIED` |
| GUI rehearsal | Playwright CLI against this local Flask server | `BROWSER VERIFIED` for observed scenarios only |
| CLI rehearsal | Local `vuln2action` command without `--execute` | `LOCAL RUNTIME VERIFIED`; simulated remains simulated |
| Model/human evaluation | Not run in D.3 | `NOT EVALUATED` unless prior evidence is independently validated |

## Browser selectors

Prefer accessible label `CVE ID`, accessible label `Or paste a vulnerability description`, and button role/name `Analyze`. Use visible text for result checks; use DOM evaluation only to count anchors and inspect same-origin requests. Save screenshots under `reports/demo-readiness/evidence/`.

## Scenario plan

| ID | Action | Expected |
|---|---|---|
| A-01 | Load `/` at 1440x900 | Local page/assets load; form available; no T5/NVD/external request |
| A-02 | GET `/health` | Health response and local dataset counts |
| A-03 | Submit `CVE-2021-44228` | Local retrieval benchmark provenance; CAPEC selection/reference flow; no live NVD claim |
| A-04 | Submit `CVE-2099-12345` | Not-in-local-data response; no fabricated record or stale result |
| A-05 | Submit `CVE-2024-0001` | Explicit fake/sample badge; no real-CVE claim |
| A-06 | Inspect ExploitDB section and DOM | Direct/semantic statuses shown; no raw snippet; only validated HTTP(S) links |
| C-01 | `vuln2action --list-samples` | Local sample IDs; no network or Docker |
| C-02 | `vuln2action --sample CVE-2024-0001 --json-only` | `SIMULATED`, rule-based provider; no real lab PASS |
| B-01 | T5 generated GUI | `NOT_RUN`; no inference in D.3 |
| D-01 | Docker lab | `NOT_RUN` locally; cite exact remote CI job only |

## Failure handling

If port 5000 becomes occupied, do not stop or reuse that service; identify it and stop the rehearsal. Use a different port only if the app is launched explicitly on that port and record it. If browser tooling is unavailable, report test-client-only evidence. Shut down only the server process launched for this rehearsal after collecting evidence.