# CWE-less CVE to CAPEC similarity candidates

## Status: IMPLEMENTED; real-data effect NOT EVALUATED

`scripts/build_reproduction_dataset.py` now supports the opt-in flag `--infer-missing-cwe`. With the flag omitted, candidate generation remains the existing CWE-to-CAPEC relation path. When enabled, a CVE with no CWE and a non-empty description is compared against the CAPEC catalog by the existing `TfidfCapecSelector` vectorization. Up to five candidates are written as separate rows, ordered by cosine score and then numeric CAPEC id.

Every inferred row has `candidate_source: "tfidf_similarity"`, `inferred_from_similarity: true`, and a `similarity_score`; `cwe_id` is null. These candidates are hypotheses and must not be presented as observed CWE/CAPEC links or evaluation labels. Existing CWE-derived rows are unchanged when the option is enabled.

No full reproduction snapshot is present in this checkout, so no real dataset was rebuilt and no real-world candidate counts or quality metrics are claimed. Tests use synthetic records only to validate the opt-in/default-off behavior, stable ordering, provenance, and score propagation. The default-off path returns the same candidate rows as before; the optional test confirms the builder ignores inference score data while the flag is false.

## Verification

- `python -m pytest -q tests/unit/test_reproduction_dataset.py`: 14 passed.
- Full-corpus count of CWE-less CVEs: **NOT EVALUATED** (full snapshot missing).
- Candidate quality against independent references: **NOT EVALUATED**.
