# Test and runtime results

Audit date: 2026-12-14. No tests that run Docker, train models, download data, execute exploits or run heavy benchmarks were launched.

| Check | Result | Scope |
|---|---|---|
| `pytest -q tests/unit tests/integration/test_pipeline.py tests/integration/test_capec_pipeline.py --ignore=tests/unit/test_gui_fixture.py --basetemp <temp>` | PASS, 369 passed in 10.18s | Docker integration excluded; GUI fixture test excluded because default can load local 891 MB checkpoint |
| `python -m ruff check src api scripts tests evaluation` | PASS | Static lint |
| `python -m ruff format --check src api scripts tests evaluation` | PASS, 167 files already formatted | Formatting only |
| `python -m compileall -q src/vuln2action api scripts tests evaluation` | PASS | Syntax/bytecode compilation |
| `python scripts/verify_demo_freeze.py` | PASS | 14 SHA entries; artifact remains SIMULATED/rule_based |
| API/GUI in-process TestClient | PASS | Routes and status cases below; no server launched |
| CLI JSON smoke | PASS | sample exit 0/SIMULATED; unknown sample exit 2 |
| Retrieval evaluation `--json-only` | PASS | 9-case CWE retrieval benchmark, 31-doc corpus, no output file saved |
| Actual T5 smoke | PASS for load/decode; FAIL as structured output quality | one local CPU inference, checkpoint `models/t5-capec-flows`, 64-token cap, one beam |
| Docker local | NOT RUN | opt-in/environment-changing; CI evidence is remote |
| Full GUI default checkpoint load | NOT RUN | would load large checkpoint; explicit disabled path used |

## Runtime details

API: `/cve` 200 with 3 records; known detail 200; unknown detail 404; `POST /analysis` 200, `rule_based`, CAPEC-591 and 3 contexts; `POST /reproduction` 200 with `SIMULATED` and `execution.simulated=true`.

GUI: `/health` 200 with 3 CVEs/615 CAPEC patterns; known analysis 200, CAPEC-591 and TF-IDF; generation unavailable because checkpoint explicitly disabled; unknown/no-input 400; form 200 and labels catalog reference flow separately from generated flow.

CLI: known sample exit 0, `rule_based`, SIMULATED; unknown sample exit 2.

T5 output: one `review` step with repetitive generic detail; safety flagged missing Explore, Experiment, Exploit. This verifies weights load and text decode, not useful generation.

Retrieval benchmark: keyword precision@3 .185185, recall@3 .416667, MRR .525132, coverage 9/9; TF-IDF .222222/.611111/.611111, coverage 9/9; semantic backend .296296/.75/.791667, coverage 9/9. This “semantic” implementation is lexical word/character TF-IDF blend, and benchmark is not CAPEC top-1 accuracy or paper reproduction.

## Remote CI evidence

GitHub Actions workflow `CI`, run #61 / ID `49328779520`, on identical commit SHA `c8002da…`, conclusion success; Python 3.11, Python 3.12 and Docker lab integration jobs succeeded, including teardown. This is remote runner evidence. Docker was not run on this workstation and the frozen demo is not PASS.
