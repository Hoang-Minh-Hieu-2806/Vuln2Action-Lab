# Stage 1 — exact resume from step 3000

Source: Kaggle kernel `phamquang0606/v2a-t5-stage1-resume-only` version 1 (`COMPLETE`).
Weights (891 MB) are NOT committed here; they are in the private Kaggle dataset
`phamquang0606/v2a-stage1-resume-output`. This folder keeps the small evidence files.

## Protocol

- Resume source: `checkpoint-3000` with optimizer/scheduler/RNG, `global_step=3000`, `epoch=4,637`.
- Holdout: seed-44 group split (train 46.440 / validation 3.628 / test 5.352),
  manifest SHA-256 `73818dae4f0cf8a08764d149fabd981e926afb402df374ecb86ef62d948e06f0`,
  `group_split_disjoint = true`, expected rows = written rows.
- Result: `global_step=7260`, `epoch=10.0`, `checkpoint_manifest.json` status `COMPLETE`.
- `training_config.json`: lịch 50 epoch, dừng epoch 10, FP32, 2×T4, `total_steps=36300`,
  `warmup_steps=3630`, `resume_from_checkpoint=.../v2a-stage1-resume-cp3000`.
  Lịch LR được tính lại theo split seed 44 (không phải `max_steps=32350` của T8 cũ).

## Hashes

- `final/model.safetensors` (not committed): 891.644.712 B, SHA-256
  `abaeed0941b3402d39cf702fd4c7dec5000d2ce66b5f0756c537dbf1bcab826a`.
- `final/config.json`, `tokenizer.json`, `tokenizer_config.json` hashes: see `checkpoint_manifest.json`.
- `training_config.json` SHA-256: `b49d2ed1d71f7fe6148c423f4b8c32b3b384b1fd3065ff96d646df71e04b47ee`.

Not paper-comparable: 10/50 epochs, ~176 CAPEC with flow, 2×T4, self-built data.
Test seed 42/43 were already consumed; seed 44 is a fresh holdout and is used once by the eval kernel.
