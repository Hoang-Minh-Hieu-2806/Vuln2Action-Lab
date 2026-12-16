# CAPEC/CWE Data Quality Comparison

Audit date: 2026-12-16. Counts are recomputed in memory from local XML and JSON; source files were not changed.

## Catalog and relation counts

| Measure | CAPEC XML side (`Related_Weakness`) | CWE XML side (`Related_Attack_Pattern`) |
|---|---:|---:|
| Raw catalog nodes | 615 CAPEC | 984 CWE |
| Unique IDs | 615 | 984 |
| Raw relation rows | 1,214 | 1,212 |
| Unique CWE–CAPEC pairs | 1,212 | 1,212 |
| Duplicate relation rows | 2 | 0 |
| Relations shared across sources | 1,212 | 1,212 |
| Source-exclusive unique relations | 0 | 0 |
| Missing referenced CWE/CAPEC IDs | 0 | 0 |
| Malformed catalog IDs / relation IDs | 0 | 0 |

The two duplicate CAPEC-side XML associations are CWE-1258/CAPEC-545 and CWE-308/CAPEC-644, each occurring twice. In-memory deduplication removes one duplicate row per pair; no source file was edited. The complete unique relation sets are identical. See `relationship-diff.csv` for the duplicate-row ledger; the source-exclusive relationship diff is empty.

## Degree distributions (unique relations)

| Axis | Nodes with at least one relation | Isolated catalog nodes | Min degree | Mean degree | Max degree |
|---|---:|---:|---:|---:|---:|
| CWE | 336 | 648 | 1 | 3.6071 | 59 |
| CAPEC | 450 | 165 | 1 | 2.6933 | 16 |

Both relation representations have the same degree distribution after normalization and deduplication. The relation graph is many-to-many; no parent/child CWE closure is performed by either CAPEC selector.

## Status, descriptions, normalization

- CAPEC status counts: 402 Draft, 154 Stable, 56 Deprecated, 2 Usable, 1 Obsolete.
- CWE status counts: 498 Incomplete, 432 Draft, 28 Deprecated, 26 Stable.
- 44 CAPEC entries have an empty description; 18 duplicate nonempty normalized description strings were found.
- One unique CWE–CAPEC relationship points to a Deprecated or Obsolete CAPEC entry. Both selection implementations discard status attributes in their normalized records and do not filter deprecated entries.
- The MITRE parsers normalize IDs by prefixing the XML numeric IDs, remove XML namespaces, and deduplicate relation IDs within each record. Candidate index input CWE values are uppercased and filtered by `^CWE-\d+$`. No zero padding or parent CWE expansion is done.
- Normalized identifiers in both snapshots are all valid numeric CWE/CAPEC IDs; cross references all resolve within the corresponding loaded catalogs.

## Processed catalog verification

`data/processed/reproduction/capec.json` contains 615 records. Every serialized `CapecRecord` matches the current `parse_capec_xml` output and its 1,212 unique `related_cwe_ids` match the CAPEC XML side. This is content-level corroboration for this checkout, not a historical upstream download record. The processed JSON itself omits CAPEC status and source provenance fields.

## Relationship classification

After deduplication:

- Shared direct relation: 1,212 pairs, because each appears in both MITRE mirror fields.
- CAPEC-side only: 0.
- CWE-side only: 0.
- Conflicting endpoint relation: 0.
- Similarity-derived relationship: none is added to the candidate relation graph; TF-IDF ranking occurs afterward.
- Manually curated relationship: none identified in the examined generation path.

No relationship-level semantic correctness claim is made. A structurally valid MITRE relation does not prove that the CAPEC is the best description of a specific CVE.
