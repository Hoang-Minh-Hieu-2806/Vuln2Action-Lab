# CAPEC/CWE Data Provenance

Audit date: 2026-12-16. All files were read-only.

## Provenance matrix

| Attribute | Processed reproduction catalog (`capec.json`) | Pipeline CAPEC index (`CapecIndex`) |
|---|---|---|
| Original source | Local MITRE CAPEC XML snapshot; the fixture marker says it is generated from the local CAPEC catalog | Same local MITRE CAPEC XML snapshot |
| Source URL declared by repository | `https://capec.mitre.org/data/xml/capec_latest.xml` in `scripts/download_data.py` | Same URL |
| Embedded version/date | CAPEC 3.9 / 2023-01-24, preserved in source XML but not in JSON records | CAPEC 3.9 / 2023-01-24 |
| Acquisition timestamp/upstream verification | UNKNOWN; raw file is git-ignored and has no download manifest | UNKNOWN; only source XML embedded metadata and current local SHA are available |
| Local source SHA-256 | `70279a2dff0cb0ad79e546adb07828335a704ad5210e047e09e986172fc9e34d` | Same |
| Normalized schema | `CapecRecord`: ID, name, description, abstraction, parent CAPEC IDs, Related_Weakness CWE IDs, execution flow | `CapecDocument`: ID, name, description, CWE IDs, plus index `CWE -> CAPEC` |
| Original relationship field | Parsed from `Attack_Pattern/Related_Weaknesses/Related_Weakness` | Parsed from the same field |
| Relationship type | Direct MITRE-declared Related_Weakness association, copied to normalized `related_cwe_ids` | Direct MITRE-declared association; candidate expansion reverses it into a CWE lookup |
| Number of CAPEC records | 615 | 615 |
| Unique CWE–CAPEC relations | 1,212 | 1,212 |
| Transformation | `scripts/build_reproduction_dataset.py` calls `parse_capec_xml`; the local fixture is bytewise-independent JSON but its parsed records exactly match parser output | `parse_capec_related_weaknesses` then `build_capec_index`; duplicate IDs/relations are deduplicated |
| Provenance quality | Derived snapshot content matches current XML parse exactly, but no local generation manifest, timestamp, or source hash | Source location is attached at runtime; no release-lock or upstream hash manifest |

The local `data/processed/reproduction/DEMO_FIXTURE.md` explicitly says this directory was generated from tracked sample CVEs and local CAPEC, is a demo fixture, has an intentionally empty reference file, and is not the paper split or suitable for research metrics. The expected full-dataset `stats.json`, `manifest.json`, and `cwe_capec.jsonl` are absent. The local `capec.json` nevertheless has 615 entries and its full parsed JSON records and 1,212 relationship set exactly equal the current raw XML parser output.

The repository generator `build_cwe_capec_pairs` forms the set union of two mirror directions: CWE XML `Related_Attack_Pattern` (CWE-side) and CAPEC XML `Related_Weakness` (CAPEC-side), restricted to known IDs. For these local snapshots, the deduplicated sets match exactly. The persisted candidate rows are CVE-specific expansions over those pairs; this checkout only has three sample rows and they carry no source/version metadata.

## Source bytes and versions

- CAPEC: 3,849,998 bytes; version 3.9; embedded date 2023-01-24; SHA-256 above.
- CWE: 19,105,731 bytes; version 5.0; embedded date 2026-10-28; SHA-256 `47165a9593def89c69b9ef50c34d99ac68db55df8373613e85e9cc9ceecefb1d`.
- The source timestamps embedded in XML are release metadata, not retrieval timestamps. Filesystem last-write times are not used as provenance.

## Relationship interpretation

The current local pair of XML catalogs represents matching direct associations in two reciprocal fields. The reproduction builder's union therefore adds no new unique relation for these snapshots. It is still a transformation that could create a union/derived edge for other versions; it should not be labeled as a new authoritative relationship without retaining the originating field. Text similarity is a separate ranking operation over the direct CWE-linked candidate set. A ranked CAPEC is a prediction, not CVE-to-CAPEC ground truth. No manual relation additions were found in the traced builder path.
