# D.2 preflight

Read-only preflight was captured before launching the local application on 2026-12-17. No unrelated process was stopped.

## Repository snapshot before D.2

- Branch: `main`
- HEAD: `21c135e7aa23a921cffc885806196763c3fb656b`
- Parent: `74d7dffe1cf9c33ef7490e990d95e75ae6ab526e`
- Staged: none
- Deleted: none
- Pre-existing tracked modifications from earlier GUI work: `README.md`, `docs/gui-report-vi.md`, `gui/static/style.css`, `gui/templates/index.html`, `tests/unit/test_exploitdb_gui_integration.py`, `tests/unit/test_gui.py`.
- Additional tracked modifications already present for D.1.3: `gui/app.py`, `src/vuln2action/mapping/shared_capec.py`, `src/vuln2action/pipeline/analyze.py`, `src/vuln2action/retrieval/capec.py`.
- Pre-existing untracked paths included `gui/static/app.js`, `tests/unit/test_gui_remediation.py`, reports `gui-ux-audit/`, `gui-ux-remediation/`, `capec-ranking-evaluation/`; D.1.3 artifacts `reports/d13-remediation/`, `src/vuln2action/utils/cwe.py`, and `tests/unit/test_d13_remediation.py` also existed. They are preserved.
- `reports/gui-browser-qa/` and `gui/static/favicon.svg` did not exist at preflight.
- Full final Git status/stat/name-only output is retained under evidence. D2 did not stage, commit, push, reset, clean, stash, restore, checkout or switch branches.

## Process isolation

- PID 10096 and child/wrapper host PID 20668 were the current Codex task processes. No separate OpenCode process/session associated with this checkout was found.
- User Chrome and Edge WebView processes were present but were not attached, controlled or terminated. `playwright-cli list` reported no active browser sessions before D2.
- No project Python/node server was present. Port 8080 belonged to unrelated `AgentService.exe`; port 5001 was free. Local GUI servers later launched by D2 were bound only to loopback and stopped by closing their own sessions.

## Evidence integrity

No D.0, C.3, C.4.1, D.1, D.1.2 or D.1.3 report was overwritten. The D2 report directory was additive. Existing ignored `.playwright-cli/` files were preserved.
