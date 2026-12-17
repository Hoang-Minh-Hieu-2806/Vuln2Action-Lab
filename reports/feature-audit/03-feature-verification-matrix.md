# Feature verification matrix

| Feature | IMPLEMENTED evidence | TESTED evidence | EXECUTED evidence | VERIFIED result / limit |
|---|---|---|---|---|
| CAPEC catalog and selector | `src/vuln2action/mapping/capec.py` `CapecMapper.map_cve`; GUI selector in `gui/app.py` | `tests/unit/test_capec_mapping.py`, `tests/unit/test_capec_selection.py` | API/GUI sample request | CAPEC-591 selected; not independent accuracy |
| CVE API | `api/main.py` routes; `connectors/ingestion.py` sample loader | `tests/unit/test_quality_fixes.py`, ingestion tests | TestClient smoke | list=200 (3), detail=200, missing=404 |
| Analysis pipeline | `src/vuln2action/pipeline/analyze.py::analyze_cve` | `tests/integration/test_pipeline.py`, `test_capec_pipeline.py` | TestClient POST | 200, rule_based, 3 retrieval contexts |
| Reproduction API/CLI | `src/vuln2action/reproduction/{executor,validator}.py`; CLI entrypoint | executor/reproduction/CLI tests | both smoke paths | SIMULATED; no exploit/lab execution |
| Flask GUI | `gui/app.py::create_app`, `analyze_cve`; `gui/templates/index.html` | `tests/unit/test_gui.py` | TestClient with checkpoint disabled | 200 route, 400 invalid, reference distinct; generated unavailable |
| T5 inference | `src/vuln2action/generation/t5.py::T5Generator.generate`, local `models/t5-capec-flows` | `tests/unit/test_generation_t5.py` | one CPU local inference | load/decode works; malformed/repetitive one-step output; no phase coverage |
| Paper checkpoint | `checkpoint-3465` local ignored weights | prior provenance records | no inference in GUI smoke | 891,644,712-byte weight; existence/hash only in provenance report; not used here |
| Retrieval benchmark | evaluation harness | tests | 9-case run | keyword P=.1852/R=.4167/MRR=.5251; TF-IDF .2222/.6111/.6111; semantic .2963/.75/.7917; CWE retrieval only |
| SBERT mapper | `src/vuln2action/mapping/exploit.py::SbertExploitMapper` | `tests/unit/test_sbert_exploit_mapper.py` with fake encoder | no real model | BLOCKED: missing package and model |
| Exploit code connector | `src/vuln2action/connectors/exploitdb_code.py::fetch_exploit_code` | `tests/unit/test_exploitdb_code.py`, mocked network | no external call | fixed host, path/suffix/id checks, timeout/size, cache; no paper-scale retrieval proof |
| Frozen demo | `artifacts/demo/final-...` | verifier script | `verify_demo_freeze.py` | PASS verifier, 14 SHA entries; demo status SIMULATED |
| Real toy-lab artifact | `artifacts/demo/cve-001` | prior tests/remote CI | not run this audit | stored status PASS, fixed-marker toy validator scope |
| CI | `.github/workflows/ci.yml` | GitHub Actions #61 | remote same-SHA run | Python 3.11/3.12 and Docker integration jobs success; not local execution |
| Research human evaluation | blank reviewer package | package tests only | no reviewers | NOT IMPLEMENTED as result |
| Resource utilization | historical CPU artifact | no matching paper setup | no A100 run | NOT COMPARABLE to paper |

“VERIFIED” never means output correctness unless an independent correctness protocol is named.
