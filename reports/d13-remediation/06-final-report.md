# Phase D.1.3 final report

## Verdict: COMPLETE

F-1, F-2, and F-3 are fixed within the requested scope. The complete targeted
regression matrix passed, Ruff check passed, `git diff --check` passed, and
the additive manifest is verified.

## Design

`CapecMapping.candidates` remains the canonical method-independent pool,
distinct from ranked `selection.results`. The shared service now builds both
from one CWE-normalized, status-filtered relationship set while retaining the
legacy pool order. A common CWE helper removes the index/selection input
format discrepancy. A server-side Jinja filter validates URL schemes and
authority before source links enter rendered HTML; artifact and API reference
data remain intact.

## Verification

- Focused D.1.3: **47 passed / 0 failed / 0 errors / 0 skipped / 0 deselected**
- Required regression suites: **388 passed / 0 failed / 0 errors / 0 skipped /
  0 deselected**, across 14 test files.
- Ruff check: passed; no formatter run.
- `git diff --check`: passed.
- New manifest: all listed hashes verified after final report writes.

## Git and scope

- Branch: `main`
- HEAD: `21c135e7aa23a921cffc885806196763c3fb656b`
- Parent: `74d7dffe1cf9c33ef7490e990d95e75ae6ab526e`
- Staged: none
- Deleted: none
- Existing D.1/D.1.2 dirty files and untracked artifacts remain present.
- D.1.3 changed only the shared CAPEC/CWE path, GUI source URL validation,
  focused tests, and this additive report directory.
- No dataset, checkpoint, ranking policy, C.3/C.4.1 history, or prior D.0/D.1
  report was changed. No commit or push occurred.

## Remaining limits and D.2 handoff

No browser was used; rendered HTML was validated with Flask's test client and
an HTML parser. No T5, NVD live call, Docker, training, benchmark, exploit, or
PoC ran. Existing local changes remain uncommitted and were preserved.

The repository is **ready for D.2 implementation/testing** under the D.1.3
contract. Review and disposition of the pre-existing dirty worktree remains a
separate owner decision; D.1.3 did not stage or commit it.

