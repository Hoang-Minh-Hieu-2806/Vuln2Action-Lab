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

Seed-45 group split of the T5 dataset (source `group_split_check.json` and
`data/external/t5_stage1_resume6_output/README.md`):

| Split | Rows |
|---|---:|
| Train | 52,280 |
| Validation | 1,591 |
| Test | 1,549 |
| Total | 55,420 |

The 1,549 test rows contain 19 distinct CAPEC groups; the largest are CAPEC-108 (499),
CAPEC-76 (431), CAPEC-111 (277), CAPEC-653 (114).

## 5. Splits and leakage controls

- Reproduction-level split: 43,904 train / 10,976 validation / 100 CAPEC evaluation /
  20 human evaluation = 55,000 CVEs.
- T5 split is **group-disjoint by CVE** (`group_split_disjoint = true`), threshold 0.85,
  manifest SHA-256 `1a6834f0330fc4458132abaa06e5db8522befa5e27c1518b503bfa4df857efff`.
- Stage-2 split (seed 43) is separately group-disjoint; its fixed test has 10,117 rows
  (`data/external/t5_stage2_full_eval_output/README.md`).
- **Split-label caveat:** the row-level `split` column in `flow_test.jsonl` still carries
  upstream labels (`train` 1,258 / `validation` 291), not `test`. File-level group split
  is the authoritative test membership; the eval artifact also records `split=validation`
  because of a file-name workaround (see `reports/demo-readiness/02-seed45-provenance-investigation.md`).
  Do not read the row column as group-split membership.

## 6. How the dataset is used

| Use | Data | Notes |
|---|---|---|
| Stage-1 T5 training | seed-45 train (+ validation for monitoring) | t5-base, seed 42, resumed from checkpoint-20000, stopped at epoch 30 |
| Stage-2 T5 training | seed-43 train | t5-base, seed 42 (default), epoch 5, target `target_exploit_techniques` |
| Fixed-test evaluation | seed-45 test (stage 1), seed-43 test (stage 2) | BLEU 0.1080 / ROUGE-L 0.2601; BLEU 0.2817 / ROUGE-L 0.3711 |
| GUI demo (model quality) | `evaluation/datasets/demo_seed45_test.json` | 2 CVEs selected from the seed-45 **test** split, never trained on |
| GUI demo (lab pipeline) | CVE-2021-41773 | Lab workflow demo only; this CVE is **not** in the T5 test split |
| Retrieval benchmark | 9 CVEs | Separate from T5 splits |
| CAPEC benchmark | 120 CVEs | Separate from T5 splits |

## 7. Provenance

| Artifact | SHA-256 / status |
|---|---|
| Seed-45 split manifest | `1a6834f0…57efff` (from `group_split_check.json`) |
| Stage-1 checkpoint weights | `cc0619fe…9305dab9` (`checkpoint_manifest.json`) |
| Stage-2 checkpoint weights | `2ccfae42…09de048` (measured at load time) |
| Demo test selection | `evaluation/datasets/demo_seed45_test.json` records the prediction and flow source hashes |

## 8. Known limitations

- The seed-45 split manifest itself is not checked in (only its hash and counts); test
  membership of individual CVEs is verified against the 1,549-row prediction file.
- Raw and external data are git-ignored, so a fresh clone cannot rebuild the splits
  without the Kaggle artifacts listed in the README.
- CAPEC labels are the upstream flow dataset's CAPEC selection, not an independent
  CVE→CAPEC ground truth.
