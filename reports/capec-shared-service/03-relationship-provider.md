# Canonical relationship provider

`RelationshipCatalog.load` parses local CAPEC XML and reads `Related_Weakness`, normalizes IDs, deduplicates edges, retains source record/type, and reports version/date/hash/duplicates. CWE references are checked against local CWE XML; hash and availability are reported. Returned paths are repository-relative; external configured paths get a generic label. Missing/corrupt XML is explicit; `capec.json` is not a fallback.

CAPEC XML v3.9 / 2023-01-24: 615 CAPEC records, 1,212 unique CWE-CAPEC edges, 2 duplicate edge occurrences, zero unknown CWE references. SHA-256 `70279a2dff0cb0ad79e546adb07828335a704ad5210e047e09e986172fc9e34d`. CWE XML SHA-256 `47165a9593def89c69b9ef50c34d99ac68db55df8373613e85e9cc9ceecefb1d`. Status counts: Draft 402, Stable 154, Deprecated 56, Usable 2, Obsolete 1.
