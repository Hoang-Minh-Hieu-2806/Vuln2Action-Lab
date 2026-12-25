# T8 group-split retrain report — Vuln2Action-Lab

Status: **COMPLETE — fixed TEST evaluated once (section 5)**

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

## 5. Metrics — fixed TEST (8.303 rows, evaluated once)

Kernel `ttalgies/v2a-t5-group-split-eval-only` version 3 is `COMPLETE`. Verified: 8.303 prediction rows, 8.303 unique CVE ids, all 8.303 in the **test** group, 0 in train, 0 in validation. Test has now been evaluated exactly once.

Artifact: `data/external/t8_group_split_test_outputs/t5_group_split_outputs/group_split_test_metrics.json` (SHA-256 `f896bf61…4805d99`); `predictions.jsonl` SHA-256 `15423778…42d88c7`; `eval_status.json` SHA-256 `9ac9840c…75006d0d1`.

| Metric | Value |
|---|---:|
| BLEU | **0,1640** |
| BLEU corpus | 0,2581 |
| ROUGE-1 F1 | 0,4036 |
| ROUGE-2 F1 | 0,1923 |
| ROUGE-L F1 | 0,2808 |
| Evaluated rows | **8.303 (fixed test)** |
| Unique predictions / rows | **18 / 8.303 (0,0022)** |
| Rows with all three phases | 7.265 / 8.303 (0,875) |
| Mean generated words | 265,1 |

Measured from `data/external/t8_full_eval_output/t5_group_split_test_eval/predictions.jsonl` after download. The original report interpreted the row-level unique ratio as severe mode collapse. The later local target-distribution audit in `reports/execution/item-2-collapse-analysis.md` qualifies that interpretation: the 8,303-row test itself has only 17 CAPEC-level reference targets, while predictions contain 18 unique outputs. Row-level uniqueness alone therefore does not establish severe collapse. Within-CAPEC output concentration remains high for some patterns, and text overlap with reference targets remains weak.

**Audit 2026-12-25:** the local downloaded copies of `metrics.json`, `predictions.jsonl` and `eval_status.json` contain CRLF line endings, so their raw-byte SHA-256 does not match `eval_manifest.json`. After LF normalization, bytes and SHA-256 match all three manifest entries exactly (`reports/execution/t8-t5-rescore-metrics-20261225.json`). The 8,303 prediction IDs match the frozen test split and input/reference text matches the saved test data. Rescoring the saved predictions with the shared `evaluation/generation/metrics.py` scorer (the scorer used by `scripts/import_flan_results.py`) gives sentence BLEU 0.164966, corpus BLEU 0.260121, ROUGE-1 F1 0.386655, ROUGE-2 F1 0.187701, ROUGE-L F1 0.277265; phase-step recall was 0.0 for Exploit, 0.442029 for Experiment and 0.253764 for Explore. The table above uses the original `scripts/evaluate_t5.py` scorer (sacrebleu + rouge_score with stemmer); use only the shared-scorer set when comparing with FLAN-T5-base.

Earlier mistaken run (version 1, notebook bug) scored the 5.736-row **validation** group: BLEU 0,2033, ROUGE-1 F1 0,4515, ROUGE-2 F1 0,1944, ROUGE-L F1 0,2895; artifact `data/external/t8_group_split_outputs/t5_group_split_outputs/group_split_test_metrics.json` (SHA-256 `c7f1455e…2a51f`). It is group-disjoint but is NOT the test result.

## 6. Verdict

- The 0,1640 figure is the **first group-disjoint, non-leaked fixed-test result**. It is NOT paper-comparable, NOT a human evaluation, and NOT a full reproduction (5/50 epochs, ~176 CAPEC with flow, 2×T4, target field `target`).
- It is lower than the leaked validation BLEU 0,4802, which is expected: 0,4802 measured memorised duplicate flows.
- Do not tune decoding, epochs or checkpoints on the test split; it has been consumed.

## 7. Credential gate — BLOCKED (2026-12-03)

- `~/.kaggle/kaggle.json` measured locally: username `minhiw`, key length 32 (legacy format). It is not the `alexdannguyen` credential.
- The `KGAT_...` token supplied in this session authenticates, but returns `403 Forbidden` for `alexdannguyen/v2a-t8-group-split` and `Permission denied` for `alexdannguyen/v2a-t5-group-split-retrain`.
- No credential was edited. No checkpoint-4158 weights and no T8 metrics were downloaded.
- Status at 2026-12-03: **BLOCKED** for the `alexdannguyen` artifacts. Superseded on 2026-12-05 by the fresh two-session run on `ttalgies` (sections 5, 8); the old blocked kernel was abandoned, not used.

## 8. Two-session execution plan (code ready, Kaggle blocked)

The single-kernel notebook timed out during evaluation and produced no usable output. Execution is now split:

- Session 1 (train only): `notebooks/kaggle/t5_group_split_train/`. Saves `final/` weights, tokenizer and `checkpoint_manifest.json` with SHA-256 of every required file; prints `TRAIN_OUTPUT_READY`. It never calls `evaluate_t5.py`.
- Session 2 (eval only): `notebooks/kaggle/t5_group_split_eval/`. Loads the checkpoint from the session-1 Kaggle dataset, evaluates the fixed test split exactly once, and prints `EVAL_OUTPUT_READY`.
- `scripts/train_t5.py` verifies the saved artifacts before reporting success; `scripts/evaluate_t5.py` streams `predictions.jsonl` per batch and maintains `eval_status.json`, so a later timeout still leaves inspectable output.

Protocol: `docs/evaluation/t5-two-session-protocol.md`. Status: implemented and unit-tested locally.

Update 2026-12-03: the current Kaggle credential is `phamquang0606`. It still cannot read the `alexdannguyen` kernel, but it **can** read `alexdannguyen/v2a-t8-group-split`; the three split artifacts were downloaded and their SHA-256 values match section 2 exactly (`fa726c86…`, `ec317eb0…`, `98390957…`). The old `alexdanngyen` kernel is abandoned, not deleted (no permission to delete it).

The new run starts from `t5-base` with **no resume** from checkpoint 3465/4158, on the frozen group-disjoint train split only. Version 1 failed immediately because the notebook lacked a `kernelspec`; metadata and cell ids were fixed and version 2 is **RUNNING** at `phamquang0606/v2a-t5-group-split-train-only`. Test rows are not touched in this session. No group-split metric is claimed until the eval session finishes and its artifact is downloaded.

Update 2026-12-04: the train kernel finished epoch 5 and saved a complete `final/` checkpoint (SHA-256 `440c2a9c…b098304`); the kernel status is `ERROR` only because cell 5 expected a `checkpoint_manifest.json` that the old, unpushed `train_t5.py` never wrote. The manifest was regenerated locally from the downloaded files and uploaded with the checkpoint in `ttalgies/v2a-t8-train-output`. The eval kernel `ttalgies/v2a-t5-group-split-eval-only` is `COMPLETE`, but scored validation (5,736 rows) instead of test because the notebook wrote all splits into `flow_validation.jsonl` — see section 5. Commit `67849cd` fixes the notebook to write test rows only; the fixed notebook was pushed as kernel **version 3** and completed with the fixed-test result in section 5. The test group has been evaluated once and must not be reused for tuning.
