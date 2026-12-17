# Security and data integrity

Only local XML/catalogs are read. API provenance avoids absolute local paths. XML errors are explicit. User descriptions are ranking text only. CAPEC metadata is not exploit proof; scores are not probabilities. No download, PoC, exploit, shell execution, Docker, training or data write was added. Existing ExploitDB implementation was not edited.


## Resumed audit correction ? 2026-12-17

Earlier cross-API fixtures omitted checkpoint_path, permitting Flask's automatic T5 checkpoint discovery. Earlier statements that no T5 inference occurred are not established; weight-loading output was observed. Those executions must not be described as inference-free. The fixture now supplies an absent checkpoint and disables Flask NVD lookup. The latest contract suite passed 10 tests in 6.87 seconds, including a new regression proving an unavailable configured FastAPI service cannot silently reload the default catalog.

Both resolved analysis and POST analysis now pass the configured shared service/method. If initialization failed, CAPEC mapping is disabled instead of attempting a default reload.
