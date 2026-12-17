# Candidate generator

`select_for_cwes` strictly normalizes CWE IDs, unions canonical XML edges, deduplicates and numerically orders CAPEC IDs. It never uses CVE candidate JSONL. Invalid/unknown CWEs become warnings; no relation returns `MAPPING_UNAVAILABLE`. Retrieval is separate from scoring. Default status policy includes all records; explicit `exclude_deprecated_obsolete` is included in provenance.
