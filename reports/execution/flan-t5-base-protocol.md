# FLAN-T5-base group-split protocol

Status: **TRAINING COMPLETE on Kaggle; checkpoint verified; EVALUATION QUEUED; candidate NOT EVALUATED**. Training ran on 2026-12-25 as `ttalgies/v2a-flan-t5-base-group-split-train-only` (Kaggle title-derived slug; metadata `id` is `ttalgies/v2a-flan-t5-base-group-split-train`) and finished `COMPLETE` (5 epochs, global step 3235, repo commit `d33d4cb2e118489bd26b129e2cf39e556bdefa79`). The private training-output dataset `ttalgies/v2a-flan-t5-base-group-split-train-output` is ready (8 files; `model/final/model.safetensors` 990,345,064 bytes, SHA-256 `5025f254…` verified locally against `checkpoint_manifest.json`). The eval kernel `ttalgies/v2a-flan-t5-base-group-split-eval-only` was pushed on 2026-12-26 and is QUEUED; no FLAN prediction metrics exist yet.

The training and evaluation notebooks are under `notebooks/kaggle/flan_t5_base_group_split/`. They require the already-mounted T8 source and frozen split datasets. The training notebook verifies the split manifest, assignments and source hashes, reconstructs train/validation/test, checks row counts and group disjointness, then trains on train/validation only. The evaluation notebook loads the completed checkpoint and generates outputs for the fixed test group only. It never reuses or deletes an output directory.

Locked settings match the T5 baseline protocol except the model identifier:

| Setting | T5 baseline | Candidate |
|---|---|---|
| Model | `t5-base` | `google/flan-t5-base` |
| Group split | train 41,381 / validation 5,736 / test 8,303 | same frozen split |
| Seed | 42 | 42 |
| Target field | `target` | `target` |
| Schedule / executed epochs | 50 / 5 | 50 / 5 |
| Maximum input / target | 512 / 512 | 512 / 512 |
| Per-device batch / accumulation | 8 / 4 | 8 / 4 |
| Learning rate / precision | `5e-5` / FP32 | `5e-5` / FP32 |
| Test batch / beams | 4 / 4 | 4 / 4 |

The exact T8 split manifest, assignment file, source dataset, test ID set, split rows, checkpoint, prediction file, repository revision, environment versions, model configuration and metric implementation are recorded or checked by the notebooks and `scripts/import_flan_results.py`. Importer output paths must be new. The importer rejects altered test IDs, test inputs/references, hashes, model/config or code provenance.

The full test set has already been used for the existing T5 result. This candidate is a planned single comparison run and must not be tuned from its test output. Metrics are computed locally with `evaluation/generation/metrics.py`; this differs from the historical T5 report's library metric path, so report direct T5/FLAN metric comparisons only after rescoring the saved baseline predictions with the same implementation. Until actual Kaggle artifacts are downloaded and validated, the matrix remains **NOT COMPARABLE** for FLAN.

No Kaggle credentials or private dataset mount paths are assumed. Train metadata now targets the `ttalgies` account; the eval metadata template targets `ttalgies/v2a-flan-t5-base-group-split-eval-only` and attaches the training output dataset `ttalgies/v2a-flan-t5-base-group-split-train-output` plus the original T8 source/split datasets. Align both metadata `id` fields with Kaggle's title-derived live slugs (`...-train-only`, `...-eval-only`) before any re-push. The eval notebook reads `repo_commit` from the training manifest and checks out that exact commit (detached HEAD) before installing the package, so later `main` commits do not invalidate a completed training run; it still rejects any commit mismatch. Kaggle GPU quota at the start of the training run had 14.48h remaining (reported 15.52h used of 30h); quota reset on 2026-12-26 to 30h (0h used at eval push).
