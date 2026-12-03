# T8 group-split retrain report — Vuln2Action-Lab

Status: **MANIFEST VERIFIED — RETRAIN QUEUED — METRICS PENDING**

## 1. Protocol

- Source dataset: Kaggle `dangthiet/vuln2action-p0-stage1`, 55,420 rows.
- Group key: normalised `target` text plus near-duplicates at `difflib.SequenceMatcher` ratio >= 0.85.
- CVE id is also unioned so one CVE cannot appear in two splits.
- Seed: 42; validation/test group ratios: 0.1 / 0.1.
- Assignment: train 41,381 rows, validation 5,736 rows, test 8,303 rows.
- Test split is fixed. Do not tune decoding, epochs or checkpoints on it.
- Retrain starts from scratch; checkpoint 4158 is not reused because it saw the old leaked validation targets.

## 2. Artifacts

| Artifact | Role | SHA-256 |
|---|---|---|
| `data/external/t8_group_split/split_manifest.json` | Group/split manifest | `fa726c86192e178ad7507a39a95cae11e54b9eaf50adc854e57a5602e7d4e9db` |
| `data/external/t8_group_split/split_assignments.jsonl` | Row-level assignment | `ec317eb0dd7b4f6fed842d26b9566732df5fb796671eb4eac592187b8f97dc6` |
| `data/external/t8_group_split/leakage_report.json` | Leakage assertions | `983909579e3921c34a00507e6d7abda2928303e152ea38ef5137dab0fad56bf9` |
| `data/external/t8_dataset/all_flows_slim.jsonl` | Source snapshot used by builder | `c8f0ac889b97290e8bb53a914e85af444e18708a3de34645545b4b6b4b451bfb` |

Builder: `scripts/build_group_split.py`. Regression tests: `tests/unit/test_group_split.py`.

## 3. Leakage assertions

- Groups after union-find: **171**.
- Exact-duplicate groups: **160**.
- Near-duplicate pairs merged: **5**.
- `cve_multi_target_groups`: **0**.
- `cve_split_overlap`: **0**.
- Shared groups train/validation: **0**.
- Shared groups train/test: **0**.
- Shared groups validation/test: **0**.
- Status: **GROUP_DISJOINT**.
- Re-running the builder with seed 42 reproduces a byte-identical manifest.

## 4. Kaggle run

- Dataset uploaded: `alexdannguyen/v2a-t8-group-split` (private, status ready).
- Kernel: `alexdannguyen/v2a-t5-group-split-retrain`, version 1.
- Notebook: `notebooks/kaggle/t5_group_split_retrain/kaggle_t5_group_split_retrain.ipynb`.
- Model: `t5-base`; target `target`; max input/target 512/512; batch 8/GPU × grad 4; FP32; 2×T4 DDP.
- Schedule: `num_train_epochs=50`, `stop_after_epoch=5`; no intermediate eval to preserve test holdout.
- Evaluation: fixed test only, beam 4, batch 4, FP32, run once.

## 5. Metrics — PENDING

To be filled from `data/external/t8_group_split_outputs/group_split_test_metrics.json` after the kernel completes.

| Metric | Value |
|---|---:|
| BLEU | PENDING |
| BLEU corpus | PENDING |
| ROUGE-1 F1 | PENDING |
| ROUGE-2 F1 | PENDING |
| ROUGE-L F1 | PENDING |
| Distinct predictions / rows | PENDING |
| Evaluated rows | PENDING |

## 6. Verdict

- Before metrics: **group-split artifact verified; research claim still pending**.
- After metrics: update claims only if the run used the generated train split and evaluated the fixed test once.
- Do not call result paper-comparable, independent human evaluation, or full reproduction without matching protocol evidence.
