# Stage 1 — resume session 6 (epoch 30)

Source: Kaggle kernel `ttalgies/v2a-t5-stage1-resume6-only` version 1 (`COMPLETE`).
Only small evidence files are committed; weights (891 MB) and optimizer checkpoints stay on Kaggle.

## Result

- Resume source: `checkpoint-20000`, `global_step=20000`, `epoch=24,4798`, with optimizer/scheduler/RNG.
- Final: `global_step=24510`, **epoch 30.0**, `checkpoint_manifest.json` status `COMPLETE`.
- `train_runtime = 36184.35 s` (~10,1 h), under the 11,5 h cap.
- `train_loss = 0,0006865` — near-perfect fit on training rows; NOT a test-set result.
- `final/model.safetensors`: 891.644.712 B, SHA-256
  `cc0619fed09cbb8b00c3f692af1d0cecd3bf7a07c46041222233682b9305dab9`.
- `stop_after_epoch=30` of a 50-epoch schedule; `save_steps=500`; `total_steps=40850`.

## Split

Seed-45 group-disjoint split: train 52.280 / validation 1.591 / test 1.549.
`group_split_check.json` confirms expected rows = written rows and
`group_split_disjoint = true`; manifest SHA-256
`1a6834f0330fc4458132abaa06e5db8522befa5e27c1518b503bfa4df857efff`.

The seed-45 **test split has not been evaluated**. No BLEU/ROUGE exists for epoch 30 yet.

Protocol: `docs/evaluation/t5-stage1-resume-protocol.md`.
