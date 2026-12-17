# Test results

- Shared provider/ranker unit tests: 9 passed.
- Cross-API contract: 9 passed in 187.26 s; eight requested CVEs used same `unified_tfidf`, candidate ordering and XML hash were compared, unknown status matched, direct EDB result objects matched.
- Shared service + CAPEC/pipeline + targeted GUI set: 20 passed, 2 deselected.
- FastAPI resolver and ExploitDB API/integration/GUI sets: 41 passed.
- Full Flask GUI suite: 22 passed.
- Ruff on touched Python and `git diff --check`: pass.

Not run: full repository suite; Word2Vec tests involving training; T5/model training/inference; Docker/lab; exploits; external API; full data rebuild. These API/unit tests are not lab validation.


## Resumed audit correction ? 2026-12-17

Earlier cross-API fixtures omitted checkpoint_path, permitting Flask's automatic T5 checkpoint discovery. Earlier statements that no T5 inference occurred are not established; weight-loading output was observed. Those executions must not be described as inference-free. The fixture now supplies an absent checkpoint and disables Flask NVD lookup. The latest contract suite passed 10 tests in 6.87 seconds, including a new regression proving an unavailable configured FastAPI service cannot silently reload the default catalog.

Both resolved analysis and POST analysis now pass the configured shared service/method. If initialization failed, CAPEC mapping is disabled instead of attempting a default reload.
