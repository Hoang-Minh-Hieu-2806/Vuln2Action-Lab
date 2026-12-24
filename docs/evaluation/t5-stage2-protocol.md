# T5 Stage 2 — protocol tách 2 phiên

Registry holdout duy nhất: `docs/evaluation/split-registry.md` (seed 43 là holdout Stage 2, đã CLOSED).

## Phạm vi

Stage 2 fine-tune T5 trên **mô tả ExploitDB đã được ánh xạ bằng SBERT** (`target_exploit_techniques`), khác với stage 1 sinh full flow (`target`). Đây là protocol riêng; không trộn số liệu với stage 1 hay hybrid.

## Dữ liệu

- Nguồn: `data/processed/reproduction/flow_dataset_stage2_sbert/` (665 technique → 45.538 mô tả, threshold SBERT 0,0, mean cosine 0,5098).
- Split: `scripts/build_group_split.py --seed 43 --threshold 0,85 --validation-ratio 0,1 --test-ratio 0,1` trên `target_exploit_techniques`.
- Manifest SHA-256: `ebd8adeacf76eb39a0e35b6b63f2349ff77ddcc1259ffc8512718e978778c2d6`.
- 139 group, status `GROUP_DISJOINT`, overlap 0.
- Số dòng: train **44.684**, validation **619**, test **10.117**.
- Dataset Kaggle: `ttalgies/v2a-stage2-split`.

**Test T8 seed 42 đã tiêu ở stage 1 không được dùng lại.** Stage 2 dùng test seed 43 hoàn toàn khác.

Artifact Stage 2 hiện tại ghi `"split": "validation"` trong `metrics.json` vì notebook cũ chép dòng test vào `flow_validation.jsonl`; đây là nhãn lịch sử, không đổi artifact. Notebook eval đã đổi sang `flow_test.jsonl` và `--split test` cho lần chạy sau.

## Cấu hình

| Hạng mục | Giá trị |
|---|---|
| Model | `t5-base` |
| Target field | `target_exploit_techniques` |
| Max input / target | 512 / **128** |
| Batch / GPU | 8 × 2 GPU × grad 4 |
| LR / optimizer | 5e-5 / AdamW |
| Lịch / thực chạy | 50 epoch / dừng epoch 5 |
| Precision | FP32 (`--no-fp16`) |
| Resume | không (train từ `t5-base`) |

## Notebooks

| Notebook | Vai trò |
|---|---|
| `notebooks/kaggle/t5_stage2_train/` | train-only; lưu `final/` + `checkpoint_manifest.json`; in `TRAIN_OUTPUT_READY` |
| `notebooks/kaggle/t5_stage2_eval/` | eval-only; đọc checkpoint từ `ttalgies/v2a-stage2-train-output`; chấm test 10.117 đúng 1 lần; in `EVAL_OUTPUT_READY` |

## Kết quả fixed test (10.117 rows, chấm đúng 1 lần)

Kernel `ttalgies/v2a-t5-stage2-eval-only` version 1 `COMPLETE`. Artifact:
`data/external/t5_stage2_full_eval_output/`; metrics SHA-256 `3ef032ba…24f1af`,
predictions SHA-256 `2ada2f35…44a3a45`. Đối chiếu: 10.117 CVE id đều thuộc test seed 43,
0 train / 0 validation.

| Metric | Giá trị |
|---|---:|
| BLEU | **0,2817** |
| BLEU corpus | 0,3631 |
| ROUGE-1 F1 | 0,4333 |
| ROUGE-2 F1 | 0,2992 |
| ROUGE-L F1 | **0,3711** |
| Unique predictions | 32 / 10.117 |

Khác task với stage 1 (`target_exploit_techniques` thay vì full flow `target`), nên **không so
trực tiếp** với 0,1640 của stage 1 hay 0,7589 của paper. Không phải human evaluation.

### Chẩn đoán bổ sung (2026-12-24)

Phân tích lại `predictions.jsonl` bằng `evaluation/generation/metrics.py`, không chạy
inference mới (`checkpoint` Stage 2 không có trong checkout):

- 10.117 rows / 10.117 CVE; 32 prediction khác nhau; 13 reference khác nhau; 0 exact match.
- Top-1 prediction chiếm 33,90%; top-5 chiếm 71,91%. Top-1 reference chiếm 53,38%;
  top-5 reference chiếm 95,58%.
- Majority-reference baseline (đoán reference phổ biến nhất cho mọi row): BLEU 0,5459,
  ROUGE-L F1 0,5863 — **cao hơn** model (0,2817 / 0,3711).
- Chia phase (cả prediction và reference cùng non-empty): Explore BLEU 0,5502 /
  ROUGE-L 0,5729 (n=7.426); Experiment 0,2531 / 0,3004 (n=8.961); Exploit 0,0159 /
  0,0626 (n=5.808). Phase Exploit gần như không khớp.
- Cả 10.117 output có đủ 3 phase marker đúng thứ tự; parser của `stage2.py` cho
  non-empty Explore 8.055, Experiment 9.161, Exploit 7.777 rows.

Chi tiết: `reports/execution/stage2-numeric-evaluation-2026-12-24.md`,
`reports/execution/stage2-test-metrics-breakdown.json`. Metric 0,2817/0,3711 vì vậy
không chứng minh Stage 2 vượt baseline; trạng thái vẫn là PARTIAL và không so được
với paper.

## Thứ tự chạy

```powershell
kaggle kernels push -p notebooks/kaggle/t5_stage2_train
# đợi COMPLETE + TRAIN_OUTPUT_READY

# tạo dataset từ /kaggle/working/t5_stage2_outputs
# -> ttalgies/v2a-stage2-train-output, cập nhật dataset_sources nếu cần

kaggle kernels push -p notebooks/kaggle/t5_stage2_eval
# đợi COMPLETE + EVAL_OUTPUT_READY

kaggle kernels output ttalgies/v2a-t5-stage2-eval-only -p data/external/t5_stage2_outputs
```

## Nghiêm cấm

- Không tune trên test seed 43 đã chấm.
- Không gọi kết quả stage 2 là paper-comparable hay human evaluation.
- Không nói SBERT đã hoàn thành §2.4 (vẫn thiếu retrieve code từ ExploitDB).
