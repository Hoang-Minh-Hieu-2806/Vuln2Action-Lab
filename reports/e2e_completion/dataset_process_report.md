# Dataset process report

Consolidated answer to the review request: how the dataset is built, split and used,
what it contains and how it is distributed. Every number below comes from a checked-in
artifact or manifest in this repository; where a value is not locally verifiable it is
marked as such.

## 1. Sources

| Source | Snapshot | Used for |
|---|---|---|
| NVD CVE API 2.0 | `data/raw/nvd` (opt-in, git-ignored) | CVE descriptions, CWE assignments, CVSS, CPE |
| CWE catalog | CWE 4.20 (`data/raw/cwe`) | Weakness records and CWE→CAPEC relationships |
| CAPEC catalog | CAPEC 3.9 (`data/raw/capec`) | Attack-pattern names, descriptions, execution flows |
| ExploitDB metadata | `data/external/exploitdb/metadata.jsonl` | CVE→exploit metadata and technique descriptions |
| CVE2CAPEC reference labels | Galeax/CVE2CAPEC snapshot | CAPEC benchmark labels only (not training targets) |

Registry: `config/datasets.yaml`. Nothing is downloaded implicitly; raw snapshots are
git-ignored and fetched explicitly with `scripts/download_data.py` /
`scripts/download_reproduction_data.py`.

## 2. Build pipeline

1. `scripts/download_reproduction_data.py` fetches raw NVD/CWE/CAPEC/ExploitDB snapshots.
2. `scripts/build_reproduction_dataset.py` normalises them into `data/processed/reproduction/`
   (CVE records, CWE/CAPEC catalogs, CAPEC candidates per CVE-CWE pair, ExploitDB rows) and
   writes the train/validation/CAPEC-eval/human-eval split.
3. `scripts/audit_reproduction_dataset.py` checks counts, referential integrity and split
   disjointness.
4. `scripts/build_flow_dataset.py` (`--stage 1`) joins each CVE with its selected CAPEC
   execution flow and writes `target` / `target_steps` / `target_techniques` plus a
   `phases` structure. Stage 2 uses the enriched `target_exploit_techniques` field.
5. `scripts/build_group_split.py` re-splits by CVE group (group-disjoint) for T5 training.
6. `scripts/build_t5_dataset.py` produces the final T5 JSONL splits used by
   `scripts/train_t5.py`.

## 3. What the dataset contains

Reproduction dataset (per CVE): `cve_id`, description, CWE ids, CAPEC candidates, CVSS,
CPE, ExploitDB references. T5 flow rows add: `capec_id`, `capec_name`, `input` (CVE
description), `target`, `target_steps`, `target_techniques`, `phases` (per-phase steps),
`step_count`, `technique_count`, `split`.

## 4. Distribution

Reproduction dataset (55,000 CVEs, paper-faithful 2002–2023 selection; source
`docs/reproduction-dataset-report-vi.md`):

| Item | Count |
|---|---:|
| CVEs with at least one CWE | 49,650 |
| CVE–CWE pairs | 57,023 |
| Candidate CAPEC links | 419,052 |
| ExploitDB metadata rows | 46,709 |
| CWE catalog / CAPEC catalog | 969 / 615 |

Flow dataset (stage 1 build; source `docs/flow-dataset-report-vi.md`):

| Item | Count |
|---|---:|
| Train + validation rows | 55,420 |
| Unique CAPEC | 176 |
| Rows with all 3 phases | 47,903 (86.4%) |
| Mean steps / techniques per row | 3.87 / 6.23 |
| CVEs without CAPEC prediction | 44,753 |
| CVEs with CAPEC but no execution flow | 14,267 |

T8 group split of the T5 dataset — **primary protocol** (source
`data/external/t8_group_split/split_assignments.jsonl`; report
`reports/execution/t8-group-split-retrain-report.md`):

| Split | Rows |
|---|---:|
| Train | 41,381 |
| Validation | 5,736 |
| Test | 8,303 |
| Total | 55,420 |

The group key is normalised `target` text plus near-duplicates at ratio >= 0.85 and the
CVE id, seed 42; tests verify `GROUP_DISJOINT` with no shared groups across splits. The
8,303 test rows belong to 17 CAPEC groups, largest CAPEC-540 (35.07%).

Seed-45 group split — **historical, provenance unverified** (source
`group_split_check.json` and `data/external/t5_stage1_resume6_output/README.md`):

| Split | Rows |
|---|---:|
| Train | 52,280 |
| Validation | 1,591 |
| Test | 1,549 |
| Total | 55,420 |

The 1,549 test rows contain 19 distinct CAPEC groups; the largest are CAPEC-108 (499),
CAPEC-76 (431), CAPEC-111 (277), CAPEC-653 (114). This split is not used as test evidence.

## 5. Splits and leakage controls

- Reproduction-level split: 43,904 train / 10,976 validation / 100 CAPEC evaluation /
  20 human evaluation = 55,000 CVEs.
- T8 split (seed 42) is **group-disjoint by CVE and target flow** and is the primary
  protocol: train 41,381 / validation 5,736 / test 8,303, 171 groups,
  `GROUP_DISJOINT`, manifest SHA-256
  `fa726c86192e178ad7507a39a95cae11e54b9eaf50adc854e57a5602e7d4e9db`.
- The earlier seed-45 split (1,549 test rows) is retained only as history; its test
  membership and source bytes are unverified and it must not be presented as a fixed
  test result.
- Stage-2 split (seed 43) is separately group-disjoint; its fixed test has 10,117 rows
  (`data/external/t5_stage2_full_eval_output/README.md`).
- **Split-label caveat:** the row-level `split` column in `all_flows_slim.jsonl` is an
  older CVE-level split and differs from T8 assignments on 21,123 CVEs; T8 membership
  comes only from `split_assignments.jsonl`. Do not read the row column as group-split
  membership.

## 6. How the dataset is used

| Use | Data | Notes |
|---|---|---|
| Stage-1 T5 training | T8 seed-42 train (41,381 rows) | t5-base from scratch, seed 42, 2×T4 DDP, stopped at epoch 5 |
| Stage-2 T5 training | seed-46 train for v2 (51,299 rows); seed-43 train historical | v2: t5-base, target `target_exploit_flow`, W2V mapping, epoch 5, 4,010 steps; historical seed-43 target `target_exploit_techniques` |
| Fixed-test evaluation (primary) | T8 test 8,303 rows (stage 1), seed-46 test 2,112 rows (stage 2 v2) | Stage 1 BLEU 0.1640 / ROUGE-L F1 0.2808; Stage 2 v2 BLEU 0.1605 / ROUGE-L F1 0.2259, below majority baseline 0.5708/0.6055; historical seed-43 BLEU 0.2817 / ROUGE-L F1 0.3711 (different task) |
| Historical seed-45 evaluation | seed-45 1,549 rows | BLEU 0.1080 / ROUGE-L 0.2601; **PROVENANCE_UNVERIFIED**, not test evidence |
| GUI demo (model quality) | `evaluation/datasets/demo_t8_test.json` | 3 CVEs selected from the T8 seed-42 **test** split, never trained on; seed-45 demo file is legacy/unverified |
| GUI demo (lab pipeline) | CVE-2021-41773 | Lab workflow demo only; this CVE is **not** in the T5 test split |
| Retrieval benchmark | 9 CVEs | Separate from T5 splits |
| CAPEC benchmark | 120 CVEs | Separate from T5 splits |

## 7. Provenance

| Artifact | SHA-256 / status |
|---|---|
| T8 group split manifest | `fa726c86…d4e9db` (`data/external/t8_group_split/split_manifest.json`) |
| T8 fixed-test metrics | `data/external/t8_full_eval_output/t5_group_split_test_eval/metrics.json` (8,303 rows; BLEU 0.1640) |
| Seed-45 split manifest | `1a6834f0…57efff` (from `group_split_check.json`); test provenance unverified |
| Stage-1 checkpoint weights | `cc0619fe…9305dab9` (`checkpoint_manifest.json`) |
| Stage-2 checkpoint weights | `2ccfae42…09de048` (measured at load time) |
| Demo test selection | `evaluation/datasets/demo_t8_test.json` (T8 seed-42 test members; verified against `data/external/t8_group_split/split_assignments.jsonl`); legacy `demo_seed45_test.json` uses unverified seed-45 |

## 8. Known limitations

- The T8 split assignments are locally verified against the 8,303 prediction rows;
  raw data and some Kaggle artifacts remain git-ignored.
- The seed-45 split manifest itself is not checked in (only its hash and counts); its
  test membership cannot be independently verified, so it is not used as test evidence.
- Raw and external data are git-ignored, so a fresh clone cannot rebuild the splits
  without the Kaggle artifacts listed in the README.
- CAPEC labels are the upstream flow dataset's CAPEC selection, not an independent
  CVE→CAPEC ground truth.
