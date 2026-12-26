# FLAN-T5-base T8 group-split run

Training was pushed to Kaggle on 2026-12-25 and finished `COMPLETE` (5 epochs, global step 3235, repo commit `d33d4cb2e118489bd26b129e2cf39e556bdefa79`). The private training-output dataset `ttalgies/v2a-flan-t5-base-group-split-train-output` is ready (8 files, checkpoint hashes verified locally). The eval kernel `ttalgies/v2a-flan-t5-base-group-split-eval-only` was pushed on 2026-12-26 and is QUEUED; no FLAN candidate metrics are available yet. The account `ttalgies` owns both kernels; Kaggle's generated train slug is `ttalgies/v2a-flan-t5-base-group-split-train-only` (the metadata `id` ends in `-group-split-train`, which caused a push warning).

## Run order

1. `kernel-metadata-train.json` now targets `ttalgies/v2a-flan-t5-base-group-split-train`; the train notebook was pushed with the listed T8 source and frozen split datasets attached. The notebook finds inputs by filename and SHA-256 and fails closed if the frozen split hashes or row counts differ. The live Kaggle slug is `ttalgies/v2a-flan-t5-base-group-split-train-only` because Kaggle derives the slug from the title; use that slug for status/output commands and align the `id`/title before any re-push.
2. Training is complete and created `/kaggle/working/flan_t5_base_group_split_train_output`. The private Kaggle dataset `ttalgies/v2a-flan-t5-base-group-split-train-output` was created from that directory (uploaded with `--dir-mode zip`; Kaggle extracted it to `flan_run_manifest.json`, `model/...`, `dataset/flow_test.jsonl`). Do not overwrite an earlier run artifact.
3. `kernel-metadata-eval.template.json` now targets `ttalgies/v2a-flan-t5-base-group-split-eval-only` and attaches the training output dataset plus the original T8 source and split datasets. The notebook discovers the training artifact by its manifest rather than assuming a mount directory.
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

6. Compare the imported FLAN metrics (`metrics.sentence_bleu_mean`, `metrics.corpus_bleu`, `metrics.means_from_score_flow`, `metrics.unique_predictions/references`) with the T5 fixed-test predictions rescored by the same implementation in `reports/execution/t8-t5-rescore-metrics-20261225.json`. Do not mix the older `evaluate_t5.py` numbers into that comparison. Report the comparison even when FLAN is worse than T5; the 8,303-row test set must not be used to select or tune the candidate.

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

The two-session layout follows the existing T5 workflow so a training timeout does not silently produce a partial test evaluation. The eval session now reads `repo_commit` from the training manifest and checks out that exact commit in detached-HEAD mode before installing the package, so later `main` commits do not invalidate a completed training run. Cell 3 still requires the evaluation repository commit to equal the training commit, preserving code provenance.
