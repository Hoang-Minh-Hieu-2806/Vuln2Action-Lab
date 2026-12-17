Audit date: 2026-12-17. SHA: `73cc7e6fd26a8173082ce1390f9d3850d9853f73`. E0 read-only inventory; no dataset/model acceptance implied.

# Dataset inventory and reuse verdict

## Measurement scope

`evidence/artifact-inventory.json` enumerates 390 files under data/raw, data/processed, data/external and models, including ignored local artifacts. It records sizes and SHA-256 for small JSON/YAML/Markdown; it does not hash every large JSONL or weight file. `catalog-and-slice.json` independently parses/hashes both XML catalogs. Directories outside audited roots/caches are not exhaustively inventoried. Counts below explicitly distinguish current parsing from historical metadata.

## Inventory and intended usage

| Dataset/artifact | Current evidence | Intended use and provenance concern | Reuse for new train / validation / test |
|---|---|---|---|
| Local CAPEC XML | v3.9, 2023-01-24; 615 Attack_Pattern entries; 3,849,998 bytes; raw SHA in evidence | Canonical relationships/reference targets; paper reports 1,024 CAPECs with unclear counting/snapshot. No equivalence from version alone. | Conditional / conditional / no labels alone. Freeze source/license and resolve paper scope. |
| Local CWE XML | v5.0, 2026-10-28; 984 Weakness entries; 19,105,731 bytes | Normalization/relationships; newer than paper's publication, cannot silently substitute. | Conditional operational data / conditional / not paper-equivalent test. Recover compatible snapshot. |
| NVD/CVE raw corpus | Required raw NVD directory/full feeds not observed in audited inventory | Original CVE descriptions and observed CWE assignments | No / no / no until source recovery/new approved snapshot. |
| `data/processed/reproduction/` | Three fake CVE fixtures; `cves.jsonl` 1,004 bytes; `cve2capec_reference.jsonl` empty; fixture marker present | Smoke/schema/GUI demonstrations only, not real CVE scientific data | No / no / no; retain for unit tests only. |
| `evaluation/datasets/retrieval_benchmark.json` | 9 cases; header says NVD2.0 API downloaded 2026-10-27 | Small CVE-to-CWE retrieval benchmark and local demo source | No large-scale training; no independent new held-out test after prior exposure. May remain regression fixture. |
| `data/external/capec_benchmark/cve2capec-2021.jsonl.gz` | 1,058,790 bytes | Partial reference mapping snapshot, not full original corpus; shared relationship source creates circularity | Recovery required; development/reference lookup only until version/label independence audited. |
| Independent CAPEC material | `data/external/capec_independent/nvd_independent.json`, `evaluation/datasets/capec_independent.json`; historical freeze report | Historical independent-label set is small (reported 21), not paper's 100/two-reviewer protocol | Preserve frozen; regression/diagnostics, not tune on or reuse as fresh test. |
| ExploitDB metadata | `data/external/exploitdb/metadata.jsonl` 21,595,406 bytes; manifest reports 46,710 records from 47,182 CSV rows, 472 duplicate IDs dropped, 30,252 with CVEs | Source URL/hash and ingestion timestamp present; raw CSV not observed. No year filter; dates 1988-01-01 through 2026-12-31 (future relative audit). Not paper1999-2023 subset. | Conditional metadata reuse only after source/license/date verification and versioned filtering. Not verified exploit labels. |
| Direct/semantic ExploitDB mappings | Precomputed files under processed inventory, direct file 67,944 bytes, W2V file 1,869,304 bytes | Direct references versus similarity hypotheses; no current independent relevance acceptance | Candidate/reference use conditional; regenerate under new frozen corpus/model manifest for training; not test truth. |
| Exploit code cache | `data/raw/exploitdb_code_cache/`, limited smoke references | Text artifacts; availability/hash not execution or permission proof | Quarantine as reference text; license/scope review first. Never execute as labels. |
| T8 Stage1 corpus | `data/external/t8_dataset/`: all_flows_slim ~108MB, train ~281MB, validation ~70MB | Legacy CAPEC-template targets; historical reports 55,420 examples. Full row/member validation not repeated E0. | Not accepted for new training/validation/test; provenance recovery and new immutable derivation required. |
| T8 split | `data/external/t8_group_split/`: assignments ~107MB, manifest ~1.36MB, leakage report | Historical grouping/protocol evidence; closed experiments | Forensic inspection only; no rerun/tune on seeds42-45. |
| Stage1 seed42/44 eval artifacts | `t8_full_eval_output/`, `t5_stage1_resume_eval_output/` | Historical metrics/predictions; some manifests and source files exist. Prior verification is historical, not re-certified E0. | Preserve; not training labels or fresh holdouts. |
| Stage2 seed43 artifacts | `t5_stage2_full_eval_output/`, predictions ~10.6MB; README reports10,117 rows | Enriched-output historical experiment; full source test rows excluded, local full Stage2 corpus/weights absent | Preserve; recover immutable source membership/parent data before relying on comparative claims. No rerun. |
| Stage1 seed45 artifacts | `t5_stage1_resume6_eval_output/`, predictions ~5.2MB; prior audit counted1,549 unique CVEs | PROVENANCE_UNVERIFIED; intended test renamed validation, original immutable split/eval manifest absent | No / no / no as verified evaluation; preserve exactly. |

A source taxonomy version can be reusable for operational lookup without being paper-compatible training data. A previous benchmark can remain useful regression input without becoming an untouched test. No table entry authorizes overwriting historical assignments.

## Seed45 disposition

The notebook intended `flow_test.jsonl`, copied it to `flow_validation.jsonl`, and invoked `--split validation`. Evaluator metadata faithfully records that argument. Missing immutable source split and evaluation manifest prevent proving actual membership. README hash agreement proves content identity only, not provenance. Keep CLOSED and label `SEED_45 = PROVENANCE_UNVERIFIED`. Evidence: preserved D3 `02-seed45-provenance-investigation.md` and its raw audit; original JSON/registry unchanged.

## Required recovery / reconstruction

For each source: original URL, retrieval timestamp, upstream version, license/redistribution conditions, raw SHA/size, producer/transformation version, normalized output hash and exclusion log. License acceptance is currently UNKNOWN for exact snapshots; no legal permission inferred from public availability.

New pipeline must preserve raw snapshots, represent CVE-CWE pair IDs, observed vs inferred relations, document empty/malformed records, deduplicate deterministic IDs, and produce immutable member/row-hash manifests. Audit exact and near duplicate descriptions and CAPEC-target templates at CVE-group level. Separate weakly supervised targets from independent evaluation judgments. Exclude demo fixtures and already-exposed evaluation cases from new untouched testing where necessary; record unavoidable overlap and stop claiming novelty/generalization.

Do not run existing builders against default historical directories: several use overwrite-capable writers and fixed seed42 defaults. Later phases must require a new output/run namespace, explicit approved protocol and non-overwrite guards. Reconstruction and full corpus scans are not run in E0.
