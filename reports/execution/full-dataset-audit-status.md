# Full reproduction dataset audit

Status: **BLOCKED â€” full local snapshot unavailable**.

The audit script was not run against the demo fixture because that would not answer the paper-scale dataset question. Inventory in this checkout found no NVD annual feed directory, no local ExploitDB metadata CSV/JSONL, and no CVE2CAPEC source snapshot. `data/processed/reproduction/` contains a three-CVE demo fixture, not a reproduction snapshot.

| Input | Checkout state | SHA-256 |
|---|---|---|
| NVD annual feeds | Missing (`data/raw/nvd/` absent) | N/A |
| ExploitDB CSV/processed metadata | Missing (`data/raw/exploitdb/` and `exploitdb.jsonl` absent) | N/A |
| CVE2CAPEC source snapshot | Missing (`data/raw/cve2capec/` absent) | N/A |
| CWE catalog | Present, `data/raw/cwe/cwec_latest.xml`, 19,105,731 bytes | `47165a9593def89c69b9ef50c34d99ac68db55df8373613e85e9cc9ceecefb1d` |
| CAPEC catalog | Present, `data/raw/capec/capec_latest.xml`, 3,849,998 bytes | `70279a2dff0cb0ad79e546adb07828335a704ad5210e047e09e986172fc9e34d` |
| Processed CVEs | Three demo rows, `cves.jsonl`, 1,004 bytes | `c785f296f09674b41f83c5c80945223da2bd8e9594f9203c6e1e083c79aab572` |
| Processed CVE2CAPEC references | Empty file, 0 bytes | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |

Therefore local counts for paper-scale CVE, CVE-CWE, CWE-CAPEC, CWE and CAPEC relationships are **NOT EVALUATED**. The two MITRE catalogs alone do not supply the missing NVD/ExploitDB/CVE2CAPEC joins. No comparison against the paper counts (114,560 / 28,831 / 46,575 / 915 / 1,024) is claimed. The presence of CWE and CAPEC XML does not prove they are the same dated snapshots used by the paper.

To unblock, place versioned local NVD, ExploitDB and CVE2CAPEC snapshots in the expected input directories, record their source dates and hashes, then run `python scripts/audit_reproduction_dataset.py --dataset <full-processed-snapshot-directory>` only after the full processed dataset has been built into a new/approved output location. The current three-row fixture must remain unchanged.

