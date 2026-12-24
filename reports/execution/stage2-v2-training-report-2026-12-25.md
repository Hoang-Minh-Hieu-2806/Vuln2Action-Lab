# Stage-2 v2 training report — 2026-12-25

Kernel `ttalgies/v2a-t5-stage2-v2-train-only` version 1: **COMPLETE**.

## Kết quả train

- Dataset: `ttalgies/v2a-stage2-v2-seed46-split` (51.299 train / 2.009 validation / 2.112 test; `GROUP_DISJOINT`).
- Target: `target_exploit_flow` (W2V-enriched, ordered techniques).
- Model: `t5-base`; max input/target 512/512; batch 4 × 2 GPU × grad 8; LR 5e-5; FP32; gradient checkpointing.
- Schedule: 50 epoch theo protocol, dừng ở **epoch 5** (`stop_after_epoch=5`), **global_step 4010**.
- Train loss (epoch 5): **1,4029**; runtime **31.170,59 giây ≈ 8 giờ 39 phút** (kernel wall ~8h44m).
- Không có validation loss trong log vì `eval_steps=100000`; validation split vẫn được giữ riêng. Test seed 46 chỉ chấm một lần ở eval kernel.

## Checkpoint đã kiểm hash

`final/model.safetensors`: 891.644.712 bytes, SHA-256 `1ec41a66…d111` — khớp `checkpoint_manifest.json`.
Các file `config.json`, `tokenizer.json`, `tokenizer_config.json`, `training_config.json` đều khớp hash trong manifest.

Artifact:
- `reports/execution/stage2-v2-training-report.json`
- `data/external/t5_stage2_v2_train_output/t5_stage2_v2_outputs/checkpoint_manifest.json`
- Dataset Kaggle: `ttalgies/v2a-stage2-v2-seed46-train-output`

## Chưa có / không tuyên bố

- Chưa có metric test seed 46; đang chạy kernel eval `ttalgies/v2a-t5-stage2-v2-eval-only`.
- Chưa cập nhật `paper-alignment-matrix.md` lên COMPLETE; chỉ làm sau khi artifact test được verify.
- Mapping vẫn là semantic candidate, không phải verified CVE→exploit mapping.
