# C.4.1 — Data and error validation

All invalid data is supplied through temporary XML, dataclass replacements, or mocks. Original CAPEC/CWE data is unchanged.

| Case | Expected / tested outcome |
|---|---|
| Missing CAPEC XML/catalog | load raises OSError; both adapters expose SOURCE_UNAVAILABLE with no CAPEC results |
| Corrupt XML / zero bytes / empty catalog / wrong root | explicit ValueError; no alternate relationship source |
| Missing CWE catalog | canonical CAPEC source remains usable; cwe_catalog_available=false plus explicit integrity warning; reference integrity is not claimed |
| Empty/corrupt/wrong-root CWE catalog | explicit ValueError, distinct from absent optional validation catalog |
| Invalid CWE ID / syntactically valid absent reference | reject catalog |
| Invalid CAPEC ID / dangling CAPEC metadata reference | reject catalog/service |
| Duplicate relationship | deduplicate candidates; retain duplicate count in provenance |
| Duplicate CAPEC record | reject instead of silently merging conflicting records |
| Empty pool / unknown CWE | MAPPING_UNAVAILABLE; no invented IDs; warning for unknown CWE |
| Missing description | deterministic zero evidence at service boundary; existing FastAPI request validation retains HTTP 422 for empty description |
| Missing metadata catalog / referenced metadata | reject, never silently discard a relationship |
| Blank name and description | preserve the global Flask corpus; neutral scores when vocabulary is empty |
| Nonfinite score | replace with zero before sorting/serialization and disclose warning |
| Unexpected scorer ValueError | propagate; only empty-vocabulary errors are treated as neutral evidence |
| Unavailable configured service | no reload of default catalog; SOURCE_UNAVAILABLE in GET/POST selection, no selected CAPEC |

`c41-negative-before.txt` records 7 failing negative tests before remediation (one corrupt-CWE case already passed). Further blank-document and whitespace fixtures also failed before their fixes. Final results are recorded in report 18.

Resolved-CVE analysis preserves HTTP 200 when the CVE is available but the CAPEC source is not; its CAPEC status explicitly says SOURCE_UNAVAILABLE. This is partial analysis, not successful CAPEC mapping. Unknown local CVE remains 404, malformed identifier remains 422, and no relationship remains MAPPING_UNAVAILABLE. FastAPI capec_mapping now agrees with capec_selection on source failure; POST gained the additive unavailable selection payload.

Source exceptions are not copied into public CAPEC responses. CAPEC paths already use safe labels. A reproduced absolute CVE provenance path was corrected in CveResolution serialization: repository-relative paths for repository files, a generic local-snapshot label outside it, external URLs unchanged. Existing source_record_id/source_snapshot fields remain.

Limits: missing optional CWE validation does not invalidate an otherwise available CAPEC relationship source; consumers must read its warning. XML descriptions retain legacy parser behavior. This phase does not claim exhaustive schema validation of every MITRE XML field.
