# Final audit

Verdict: PARTIAL. Shared service, both adapters, named rankers, additive response, tests and provenance are implemented. Ranking policy remains UNDECIDED as required by C.3.

Branch `main`, HEAD `407dc05f692b990e7067f94cdfd6cfe00050ae36`; no commit/push or branch change. Initial tracked tree was clean. C.3/D.0 untracked items remain. Local XML hashes are listed in `03-relationship-provider.md`; data/model/checkpoints/frozen artifacts were not written. Ruff and diff check passed. Scoped tests passed; full suite not run. The two APIs retain different compatibility defaults, so identical order requires configuring the same method.


## Remaining acceptance work

PARTIAL is retained for incomplete audit/test coverage, not because the ranking research policy is UNDECIDED (which is allowed). Exact scorer equivalence to the C.3 policies has not been independently established for every strategy. Negative-data tests remain incomplete for missing references, invalid source IDs, all-empty metadata, and nonfinite scores. Existing passes do not establish those behaviors. Earlier precomputed Flask Word2Vec override was removed; compatibility for deployments relying on that override requires explicit review. No broad preservation hash baseline exists for all pre-existing untracked artifacts; Git status alone does not prove byte preservation.


## Resumed audit correction ? 2026-12-17

Earlier cross-API fixtures omitted checkpoint_path, permitting Flask's automatic T5 checkpoint discovery. Earlier statements that no T5 inference occurred are not established; weight-loading output was observed. Those executions must not be described as inference-free. The fixture now supplies an absent checkpoint and disables Flask NVD lookup. The latest contract suite passed 10 tests in 6.87 seconds, including a new regression proving an unavailable configured FastAPI service cannot silently reload the default catalog.

Both resolved analysis and POST analysis now pass the configured shared service/method. If initialization failed, CAPEC mapping is disabled instead of attempting a default reload.
