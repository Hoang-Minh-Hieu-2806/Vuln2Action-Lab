# FastAPI migration

`api/main.py::create_app` initializes the shared service and validates strategy config. `/analysis/resolve/{cve_id}` passes service/strategy to `analyze_cve`; `AnalysisOutcome` and old mapping stay additive/backward compatible. No XML fallback to derived JSON.
