# Flask migration

`gui/app.py::create_app` loads the shared XML provider and enriches records with processed display/flow fields. `/api/analyze` and form analysis use shared ranking. Candidate JSONL no longer creates relationships and precomputed Word2Vec no longer overrides the configured scorer. Description-only ranking remains separate and emits no relationship evidence. CVE resolver, old fields, GUI flow and ExploitDB behavior remain.
