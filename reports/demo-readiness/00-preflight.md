# D.3 preflight

Timestamp: 2026-12-17 UTC. Repository: `Vuln2Action-Lab`.

## Repository

- Branch: `main`.
- Local HEAD: `73cc7e6fd26a8173082ce1390f9d3850d9853f73`, merge commit `Merge origin/dev into main`; parents `7ce0fe68d63d4af346bbff9374bee46e22923ba5` and `a924b4f` (see `git log -1 --format=fuller`).
- Local `origin/main`: same SHA; local `origin/dev`: `a924b4f`.
- `git ls-remote origin refs/heads/main` independently returned the target SHA; output is `evidence/git-remote-main.txt`. GitHub API was also queried during preflight and returned the same SHA. The associated Actions run is ID `50081811873` (run #81), conclusion `success`.
- `git show-ref` includes a pre-existing stash ref `c5e7e66c439bd4c4fdf66985e7cec6bc273d738f`; it was not inspected or changed. It does not appear as working-tree dirt.
- `git status --short --branch` before D.3: `## main...origin/main`; no staged, tracked modified, deleted, or untracked files. `git diff --stat` and `git diff --cached --stat` were empty. `reports/demo-readiness/` did not exist.
- No pull, branch change, commit, or push was performed.

## Process isolation and safety

At preflight, no OpenCode process was present. Codex PID 10096 and child code-mode PID 20668 were the current session; no separate repository-writing agent/session was identified. No pre-existing GUI server or port-5000 listener was found. The GUI server used later was launched by this audit, bound only to `127.0.0.1`, and shut down after rehearsal. No process was killed.

No Docker, T5, model inference, external CVE API, exploit/PoC, training, heavy evaluation, or seed 42–45 rerun was performed. The checked-in notebook was read as text only; its Kaggle clone/install/evaluation cells were not executed.

## End state

Only the new additive `reports/demo-readiness/` tree is untracked. Tracked source files remain unchanged; staged and deleted files remain absent. `.playwright-cli/` existed before this phase and was not changed or cleaned. Exact final inventory is in `11-final-report.md`.
