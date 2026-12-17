# Canonical CAPEC Source Recommendation

Decision: **Use the local MITRE CAPEC XML snapshot's `Related_Weakness` field as the canonical relationship source for a future shared service; retain the processed catalog as a derived runtime/display artifact, not as an independent source.** This is a research architecture recommendation only; no runtime behavior changed in C.2.

## Evidence and decision criteria

No numeric weights were assigned: authority and provenance are gating criteria, while candidate coverage and compatibility cannot distinguish the two paths because their normalized relationship sets are identical.

| Criterion | Raw CAPEC XML | Processed reproduction catalog |
|---|---|---|
| Source authority | MITRE CAPEC format and direct `Related_Weakness` field; repository downloader declares CAPEC URL | Derived JSON records |
| Version/provenance | Embedded version 3.9/date 2023-01-24 and locally verifiable SHA; acquisition/upstream match is unverified | No local generation manifest, version, source hash or generation time |
| Data integrity | 615 CAPEC IDs, 1,212 unique relations; two duplicate raw relation rows are visible and deduplicable | 615 records and relations exactly equal current parser output |
| Relationship semantics | Explicit CAPEC-side field states CAPEC relates to CWE | Normalized copy of the same field; builder unions in CWE-side mirror relations |
| Coverage | 1,212 pairs | Same 1,212 pairs |
| Reproducibility | Parser and source bytes are locally available; exact source hash recorded in this audit | Current content reproducible from local XML parser, but historical build provenance is absent |
| Maintenance | Requires versioned local XML snapshot and explicit update process | Convenient ready-to-load JSON; should be regenerated/validated from the canonical snapshot |
| Compatibility | Already used by FastAPI and evaluation tools | Already used by Flask for execution flows and candidate descriptions |

The raw XML is preferred because it is the direct source representation, declares its release version, and makes the relationship field's meaning visible. This recommendation does not claim that the local bytes have been independently authenticated against MITRE upstream or that a 2023 snapshot is current.

## Relationship to the alternative

No unique relationship is lost by treating the processed JSON as derived for this local snapshot: after in-memory normalization, all 1,212 pairs agree. The processed record remains useful for execution flows and GUI display. The recommendation would lose the convenience of using the JSON file as the sole relation authority; it does not recommend removing it. A future loader should validate normalized records against the pinned XML hash/version and fail or report provenance mismatch rather than silently treating stale JSON as independent ground truth.

## Ranking policy remains undecided

The current disagreement is not a relationship-data disagreement. Flask and FastAPI use different document text, query normalization, TF-IDF fitting scope and tie-breaking. The 21-case independent set is a fixed evaluation set; its exploratory ranking result must not select or tune the production ranker. A ranking policy needs a separately designated development set or a predeclared domain rule, then frozen cross-API contract tests. No canonical ranker is selected in C.2.

## Future validation

1. Obtain/record a trusted upstream release checksum or signed release provenance in a separately approved data update.
2. Pin CAPEC XML schema/version and snapshot hash in an ingestion manifest.
3. Keep CAPEC status (`Deprecated`, `Obsolete`, etc.) and decide whether they are filtered or merely labeled.
4. Validate processed content against the pinned canonical source.
5. Define a development protocol for ranker configuration; do not tune on the frozen independent evaluation set.
6. Collect independently reviewed CVE-to-CAPEC labels before making semantic correctness claims.
