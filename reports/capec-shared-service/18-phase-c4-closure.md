# C.4.1 — Shared CAPEC Service validation closure

Verdict: **COMPLETE within the explicit compatibility contract in report 14**. Ranking policy remains **UNDECIDED**. This is engineering validation, not a claim of ranking quality, production deployment validation, or full equivalence of obsolete API selection behavior.

## Pre-flight and preservation

Branch `main`; HEAD `407dc05f692b990e7067f94cdfd6cfe00050ae36`. Initial tracked changes: api/main.py, api/routes/analysis.py, gui/app.py, src/vuln2action/pipeline/analyze.py, tests/unit/test_gui.py; 227 insertions / 145 deletions. Untracked C.3 evaluation outputs, C.4 reports/service/tests and D.0 GUI audit existed before this phase. `c41-validation-baseline.json` retains exact status, diff stat/name list, untracked paths and 910 file hashes. The supplied workspace root was the repository's parent; pre-flight was then run in Vuln2Action-Lab. No branch/HEAD change, reset, clean, stash, restore, commit or push occurred.

Existing C.4 manifest/audit were PARTIAL. The service and cross-API test hashes already differed from that historical manifest at pre-flight. The additive phase_c41 section records those two differences rather than rewriting old entries. Old reports 00–13 and C.2/C.3/D.0 reports remain byte-identical. Preservation verification excludes the 20 C.4.1 or format-only files in this commit, six tracked concurrent GUI/document edits recorded by hash, and the additive manifest itself; ignored model/checkpoint directories are outside the 910-file inventory and were not written.

## Implemented

- Shared XML provider and four named rankers remain in place; no architecture rewrite.
- Reject duplicate CAPEC records and malformed/empty CWE catalogs; expose nonfinite repairs; propagate unexpected scorer errors.
- Preserve legacy blank-document corpus membership and FastAPI whitespace normalization. Display overlays cannot change canonical ranking text.
- Explicit Flask generation disable switch, defaulting to existing behavior for ordinary callers.
- Preserve missing-CWE selection payloads; align unavailable-source status in FastAPI GET/POST without changing HTTP status; sanitize local CVE provenance paths.
- Frozen Git-reference scorer fixture, negative tests, cross-method matrix, T5/network/process tripwires and self-contained GUI flow fixtures.

## Tested

| Final scope | Passed | Failed | Errors | Skipped | Deselected | Evidence |
|---|---:|---:|---:|---:|---:|---|
| Shared/closure/data/oracle/cross-API | 234 | 0 | 0 | 0 | 0 | c41-acceptance.txt / .xml |
| Related GUI/API/CAPEC/CVE/ExploitDB regression | 69 | 0 | 0 | 0 | 4 | c41-regression-final.txt / .xml |
| Total final tests | 303 | 0 | 0 | 0 | 4 | disjoint test-file scopes |

The 234 tests include 100 cross-API cases (four explicit discoverable-checkpoint isolation tests), 84 frozen-reference cases, 9 shared-service cases, 33 closure cases and 8 integrity cases. Four Word2Vec tests were deselected to avoid model training/imports. Ruff on all changed Python and retained validation scripts, git diff --check, and manifest/preservation verification were actually run; terminal evidence is retained alongside these reports.

## CI lint follow-up

GitHub Actions run [#68](https://github.com/Hoang-Minh-Hieu-2806/Vuln2Action-Lab/actions/runs/49797884115) for the pre-C.4.1 commit already failed Ruff 0.17.3 formatting on 11 repository files. Run [#74](https://github.com/Hoang-Minh-Hieu-2806/Vuln2Action-Lab/actions/runs/49998917146) failed on 18 files: the same baseline formatting backlog plus C.4.1 files. Both Python 3.11 and 3.12 jobs stopped before tests/build. C.4.1 added 7 formatting failures.

The follow-up commit applies Ruff 0.17.3 formatting to all 18 affected tracked files. Local repository-wide `ruff check src api scripts tests evaluation` and `ruff format --check src api scripts tests evaluation` both pass (205 files formatted). The workspace also contained an untracked GUI-remediation test, which was formatted locally; it is excluded from the CI-fix commit. The two tracked GUI tests had concurrent uncommitted behavioral edits, so the commit stages only their formatted HEAD versions and leaves those edits unstaged. Manifest verification hashes the index snapshot for committed files and records concurrent worktree hashes separately.

The formatter changes are behavior-neutral. The full suite exposed a separate candidate contract regression: TF-IDF had placed its ranked list in `CapecMapping.candidates`, while the legacy Word2Vec path returned a method-independent candidate pool. The resolver now fills that field from the shared canonical relationship index, preserving stable pool order across rankers. The existing Word2Vec pool regression passes.

Local checks after remediation: **717 passed, 6 skipped, 0 failed**; Ruff check and format passed; compileall, CLI sample smoke, retrieval evaluation smoke and package build passed. GitHub Actions will run the full CI after the follow-up push; its result will be reported separately.

Commands from repository root (use a fresh basetemp directory on repeat):

```powershell
python -m pytest tests/unit/test_capec_shared_api_contract.py tests/unit/test_capec_legacy_frozen.py tests/unit/test_capec_data_integrity.py tests/unit/test_shared_capec_service.py tests/unit/test_capec_closure.py -q -p no:cacheprovider --basetemp=.tmp/c41-acceptance --tb=short --junitxml=reports/capec-shared-service/c41-acceptance.xml
python reports/capec-shared-service/c41-run-regression.py --basetemp=.tmp/c41-regression-final --junitxml=reports/capec-shared-service/c41-regression-final.xml
python reports/capec-shared-service/c41-verify-manifest.py
git diff --check
```

The fixture-generation command is `python reports/capec-shared-service/c41-freeze-legacy.py`; it is for creating a missing fixture, not overwriting the retained evidence. Exact Ruff arguments and output are in c41-final-checks.txt.

Earlier executions are not reclassified as passes: initial pytest temp-directory setup produced 1 pass/87 errors; the usable pre-remediation core probe produced 79 passes; negative tests reproduced 7 failures; an over-strict socket guard broke Windows TestClient; incorrect test assumptions about Flask's field name and empty-description HTTP status were corrected without changing those contracts; the first GUI regression produced 3 failures/66 passes/4 deselected, resolved with matching temporary XML fixtures. Intermediate logs are retained. Final results above supersede them only for the final implementation.

## Runtime verified

Both real application factories and their request handlers use SharedCapecService through in-process Flask/FastAPI clients. The eight requested CVEs were exercised under all four methods and differing method pairs. Source absence, no fallback, error payloads, provenance, original fields, GUI forms/templates and flow wiring were exercised. T5 constructor/loading/inference, external network and child-process guards recorded zero forbidden calls. Existing synthetic CVEs remain labeled samples; tests did not create replacement production API results or execute reference PoC snippets.

## Not verified / compatibility limits

No deployed service, interactive browser, full repository suite, real T5 inference/loading, training, Docker, exploit, PoC, external API or ranking-quality evaluation was run. Different methods remain incomparable as probabilities. The old Flask precomputed Word2Vec override and multi-source relationship union are deliberately outside the new canonical-source contract. Zero-score retention differs from legacy positive-only rank lists. Optional missing CWE validation remains explicitly warned rather than pretending full reference validation.

There is no remaining blocker to the scoped shared-service acceptance criteria: both adapters, defined legacy strategy compatibility, negative-data handling, proven T5 isolation, same-source cross-API contract and related regression have passing evidence. Historical hash drift is retained as history, not represented as a verified old snapshot or silently replaced.


Changes to `docs/gui-report-vi.md`, `gui/static/style.css` and `gui/templates/index.html` appeared after pre-flight during concurrent GUI remediation. Their hashes and exclusion from this commit are recorded in the manifest; their changes remain untouched.
