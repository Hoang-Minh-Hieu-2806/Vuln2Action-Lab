# Shared CAPEC Selection Service Design

Design only; implementation is explicitly deferred. Canonical relationship source recommendation: pinned local MITRE CAPEC XML `Related_Weakness`. Ranking policy is still pending a development protocol.

## Domain flow

```text
CVE resolver
  -> source-assigned CWE IDs + description
  -> CWE ID validation/normalization
  -> shared CAPEC relation index (canonical CAPEC XML)
  -> ranked CAPEC candidates with relation provenance
  -> selected CAPEC record / execution flow
  -> technique text mapping (separate layer)
  -> precomputed ExploitDB semantic candidates (separate layer)
```

## Proposed boundary

```python
selection_service.select_for_cwes(
    cwe_ids,
    *,
    query_text=None,
    top_k=None,
) -> CAPECSelectionResult
```

The service owns identifier validation, relation candidate lookup, ranking strategy/configuration, deterministic order, source metadata, and unavailable/error states. Flask and FastAPI adapters pass their already resolved CVE data and serialize the same domain result; HTTP status/error translation remains in each adapter. No route should independently reconstruct the CWE-to-CAPEC graph or TF-IDF ranking.

## Result model

Each result should preserve:

- original CWE input and normalized accepted IDs;
- rejected IDs/warnings rather than silently coercing malformed values;
- CAPEC ID, name, status and candidate ranking score (if ranked);
- relation source file, schema/version, source hash and source field;
- relation type (`MITRE_RELATED_WEAKNESS_DIRECT`), with an explicit label if an adapter supplies a derived/expanded edge;
- selector method/configuration, text-normalization version and tie-break policy;
- selection status (`AVAILABLE`, `NO_CANDIDATES`, `SOURCE_UNAVAILABLE`, `DATA_ERROR`);
- selected CAPEC vs unranked candidate distinction;
- downstream execution-flow record provenance.

Scores remain similarity values, not confidence probabilities. CWE-to-CAPEC relation evidence and text-ranking evidence must remain separate. Neither becomes CVE-to-CAPEC ground truth.

## Data loading and status

Load a pinned CAPEC snapshot once per application/service. Preserve the source XML metadata and SHA-256. Build an immutable index from the CAPEC-side relation field. Attach execution-flow details from the same source version; the current `CapecIndex` lacks execution flow and status, so the future domain record should not silently drop those fields. If processed JSON remains a cache, require matching source version/hash before using it for flow display.

The current XML parser ignores CAPEC status and currently admits deprecated entries. The service must expose status and apply one explicitly configured policy; C.2 does not decide whether deprecated patterns should be excluded from selection.

## Ranking policy gate

Both existing TF-IDF variants are deterministic, but their document representation and corpus scope differ. Do not encode either choice as canonical before establishing a development protocol. The selected policy must be one shared config with fixed tokenization, CAPEC text construction, corpus scope, positive-score/empty behavior, top-k and tie-break. The 21-case independent evaluation stays untouched and is not used for tuning.

## Framework adapters and compatibility

- Flask calls the service and keeps existing top-level GUI fields (`capec_mapping`, selected record/flow, `exploitdb`); it can add relation provenance and selector config fields.
- FastAPI calls the same service while preserving `resolution`, `cwe_mapping`, `capec_mapping`, `workflow`, `exploitdb`, and `contexts`.
- Both expose the same underlying candidate IDs, scores and source evidence when service config and input are identical. Framework-specific serialization/status codes may differ only at the HTTP boundary.
- Direct CVE-to-ExploitDB mapping is unaffected. Semantic technique-to-EDB candidates remain a separate, precomputed candidate branch.
- Unknown CVE resolution and Phase B `GENERATION_UNAVAILABLE` behavior remain owned by current resolver/workflow code.
