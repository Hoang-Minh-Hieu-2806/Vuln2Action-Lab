# 10 — Phase C.4 Test Strategy

No runtime implementation is included in C.3. This is the proposed test plan for the shared service and thin Flask/FastAPI adapters.

## Unit tests

- CWE normalization: canonical `CWE-n`, explicitly supported numeric forms, malformed/null input, duplicate normalization and deterministic order.
- Candidate generation: only source-backed relations; one-to-many/many-to-many, unknown CWE, no relation, duplicate edge, missing CAPEC metadata.
- Provenance remains attached through normalization and ranking; direct, expanded and predicted relations cannot be conflated.
- Ranking tests assert declared text construction, query preprocessing, fit scope, score ordering and deterministic tie-break. Similarity is never serialized as probability/confidence.
- Empty pool/query, missing description, unknown CAPEC, malformed status and duplicate inputs have explicit outcomes.
- Deprecated/Obsolete policies assert eligible sets and status presentation; cover Stable, Draft, unknown and strict exclusion.
- Explanation identifies relationship basis separately from lexical ranking reason.
- Repeated calls, reversed/duplicate inputs and source-hash changes behave deterministically and observably.

## Cross-API contract

For identical resolved CWEs, source snapshot and ranking configuration, invoke the domain service through each adapter and assert equivalent domain candidate IDs/order/status/provenance/explanations. Separately test Flask and FastAPI HTTP serialization, errors, additive fields and legacy response fields. Do not force identical HTTP envelopes where framework contracts differ.

## Regression inputs

- Real cases: CVE-2021-44228, CVE-2017-5638, CVE-2014-6271.
- Existing synthetic samples: CVE-2024-0001, -0002, -0003, explicitly classified as synthetic.
- Unknown CVE and known CWE without CAPEC relationship.
- Direct ExploitDB exact matches and semantic candidates remain unchanged by CAPEC ranking changes.
- `CAPEC_UNAVAILABLE`, unknown-CVE status and generation-unavailable remain explicit.
- Semantic candidates cannot become exploit evidence or validated workflows.

Pin source hashes in fixtures. Never tune with the current 21-case evaluation set. Tests establish contract/regression, not semantic correctness or lab validation.
