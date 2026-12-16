# Shared CAPEC Service Test Strategy

Design only; no runtime tests or source changes were needed for this report phase.

## Unit tests

- Normalize `CWE-79`, `79`, and whitespace/case variants; reject malformed prefix, nonnumeric IDs, null values, and invalid source metadata without silently inventing IDs.
- Duplicate CWE inputs do not duplicate candidates; unknown valid CWE returns `NO_CANDIDATES` with an explicit trace.
- One CWE to many CAPECs and many CWEs to one CAPEC preserve all direct relationships and exact provenance.
- Missing CAPEC references, source corruption, empty catalog and missing source are distinct error states.
- Duplicate raw relation rows are reported/deduplicated in the normalized index without mutating source data.
- Deprecated and Obsolete CAPEC statuses follow the explicit service policy and remain visible in output.
- Ordering is deterministic for equal scores; numeric/lexical tie-break is fixed by the shared policy.
- `top_k=None`, positive `top_k`, invalid/nonpositive top-k, zero-score/empty query, and empty CWE input have explicit semantics.
- Candidate records retain the source file hash/version, original relationship field/type, selector config, warnings and score.

## Cross-API/domain contract tests

Construct one shared service instance/config and one resolved `CveRecord`. Exercise the service through Flask and FastAPI adapters. Compare the domain selection result before HTTP serialization: normalized CWEs, candidate IDs/order, ranking score, selected CAPEC, relationship provenance, warnings and status. Then assert each framework serializes these fields additively while retaining current response keys and HTTP behavior.

## Regression matrix

- CVE-2021-44228, CVE-2017-5638, CVE-2014-6271.
- Samples CVE-2024-0001/0002/0003.
- Unknown CVE-2099-12345 remains resolver 404, with no CAPEC/EDB output fabricated.
- Struts remains explicit `CAPEC_UNAVAILABLE` if the canonical catalog has no CWE-755 relation.
- Direct EDB IDs remain 3/2/23 for the three real CVEs; sample direct mappings remain `NO_MATCH`.
- Semantic EDB output stays a candidate branch and never changes direct mapping.
- Phase B resolution, NVD-disabled default, unknown states, and `GENERATION_UNAVAILABLE` behavior remain unchanged.
- GUI rendering remains escaped and reports unavailable/empty states; no `null`/undefined leakage.

## Evaluation tests vs unit tests

The 21-case independent CAPEC set may be used once as a frozen reporting check after implementation, not for tuning. The 120-case CAPEC benchmark is circular for relationship closure and must not be used as independent source accuracy. Any future tuning requires a separate development split and independently reviewed labels. No test may call Word2Vec training unless the test is explicitly marked and separately authorized.
