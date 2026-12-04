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

## 7. Credential gate — BLOCKED (2026-12-03)

- `~/.kaggle/kaggle.json` measured locally: username `minhiw`, key length 32 (legacy format). It is not the `alexdannguyen` credential.
- The `KGAT_...` token supplied in this session authenticates, but returns `403 Forbidden` for `alexdannguyen/v2a-t8-group-split` and `Permission denied` for `alexdannguyen/v2a-t5-group-split-retrain`.
- No credential was edited. No checkpoint-4158 weights and no T8 metrics were downloaded.
- Status: **BLOCKED**. Group-split numbers remain PENDING; they must not be replaced by estimates or by the leaked validation BLEU 0.4802.

## 8. Two-session execution plan (code ready, Kaggle blocked)

The single-kernel notebook timed out during evaluation and produced no usable output. Execution is now split:

- Session 1 (train only): `notebooks/kaggle/t5_group_split_train/`. Saves `final/` weights, tokenizer and `checkpoint_manifest.json` with SHA-256 of every required file; prints `TRAIN_OUTPUT_READY`. It never calls `evaluate_t5.py`.
- Session 2 (eval only): `notebooks/kaggle/t5_group_split_eval/`. Loads the checkpoint from the session-1 Kaggle dataset, evaluates the fixed test split exactly once, and prints `EVAL_OUTPUT_READY`.
- `scripts/train_t5.py` verifies the saved artifacts before reporting success; `scripts/evaluate_t5.py` streams `predictions.jsonl` per batch and maintains `eval_status.json`, so a later timeout still leaves inspectable output.

Protocol: `docs/evaluation/t5-two-session-protocol.md`. Status: implemented and unit-tested locally.

Update 2026-12-03: the current Kaggle credential is `phamquang0606`. It still cannot read the `alexdannguyen` kernel, but it **can** read `alexdannguyen/v2a-t8-group-split`; the three split artifacts were downloaded and their SHA-256 values match section 2 exactly (`fa726c86…`, `ec317eb0…`, `98390957…`). The old `alexdanngyen` kernel is abandoned, not deleted (no permission to delete it).

The new run starts from `t5-base` with **no resume** from checkpoint 3465/4158, on the frozen group-disjoint train split only. Version 1 failed immediately because the notebook lacked a `kernelspec`; metadata and cell ids were fixed and version 2 is **RUNNING** at `phamquang0606/v2a-t5-group-split-train-only`. Test rows are not touched in this session. No group-split metric is claimed until the eval session finishes and its artifact is downloaded.
