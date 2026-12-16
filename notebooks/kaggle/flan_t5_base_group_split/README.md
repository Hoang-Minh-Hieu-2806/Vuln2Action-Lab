# FLAN-T5-base T8 group-split run

This is a **prepared protocol only**. No Kaggle run was started from this machine, and no FLAN candidate metrics are available yet.

## Run order

1. Replace `YOUR_KAGGLE_USERNAME` in `kernel-metadata-train.json` with the account that will own the kernel, then upload `kaggle_flan_t5_base_group_split_train.ipynb` with that metadata. Keep the listed T8 source and frozen split datasets attached. The notebook finds inputs by filename and SHA-256; it fails closed if the frozen split hashes or row counts differ.
2. Run training to completion. It creates `/kaggle/working/flan_t5_base_group_split_train_output`. Create a private Kaggle dataset from that directory. Do not overwrite an earlier run artifact.
3. Before publishing the eval notebook, replace `YOUR_KAGGLE_USERNAME` in a copy of `kernel-metadata-eval.template.json` and add the dataset created in step 2 to `dataset_sources`. Keep the original T8 source and split datasets attached too. The notebook discovers the training artifact by its manifest rather than assuming a mount directory.
4. Run the evaluation notebook once. It writes `predictions.jsonl` and `flan_eval_manifest.json` in `/kaggle/working/flan_t5_base_group_split_eval_output`. Download both files and the training manifest, checkpoint manifest, and `dataset/flow_test.jsonl` from the training dataset.
5. Import the real results in the same repository checkout/revision that matches the Kaggle manifests:

```powershell
python scripts/import_flan_results.py `
  --predictions <downloaded-eval-output>/predictions.jsonl `
  --evaluation-manifest <downloaded-eval-output>/flan_eval_manifest.json `
  --training-manifest <downloaded-train-output>/flan_run_manifest.json `
  --test-data <downloaded-train-output>/dataset/flow_test.jsonl `
  --out results/flan-t5-base-group-split-<run-id>.json `
  --report-out reports/execution/flan-t5-base-group-split-<run-id>.md
```

The importer checks the frozen split and assignment hashes, the 8,303 test IDs, test rows, predictions, configuration, repository revision, and metric-code hash before writing metrics. It refuses to overwrite output paths. The output is **NOT COMPARABLE** to the paper. Compare it with the T5 baseline only after using the same scorer/protocol for both saved prediction sets; do not tune on the fixed test.

## Locked settings

| Setting | Value |
|---|---|
| Model | `google/flan-t5-base` |
| Baseline model | `t5-base` |
| Source split | Existing T8 group-disjoint manifest, seed 42, threshold 0.85 |
| Rows | Train 41,381; validation 5,736; fixed test 8,303 |
| Train schedule / executed | 50 scheduled epochs / 5 executed epochs |
| Target | `target` |
| Input / target maximum length | 512 / 512 |
| Per-device batch / gradient accumulation | 8 / 4 |
| Learning rate | `5e-5` |
| Precision | FP32 |
| Evaluation batch / beams | 4 / 4 |
| Metric implementation | `evaluation/generation/metrics.py` via local importer |

The two-session layout follows the existing T5 workflow so a training timeout does not silently produce a partial test evaluation. The eval session rejects a different `main` commit from the training session, preserving code provenance.
