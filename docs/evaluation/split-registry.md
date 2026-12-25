# Split registry — trạng thái cuối cùng

Bảng này là **nguồn chuẩn** cho mọi seed/holdout. Không tạo thêm tên gọi mới ngoài bảng này.
Mỗi test split đã được chấm **đúng 1 lần**; **không tune, không chạy lại** trên seed 42–46.

| Seed | Manifest SHA-256 | Train / Val / Test | Dùng cho | Test đã chấm | Trạng thái |
|---:|---|---:|---|---|---|
| **42** | `fa726c86192e178ad7507a39a95cae11e54b9eaf50adc854e57a5602e7d4e9db` | 41.381 / 5.736 / 8.303 | Stage 1 T8 ban đầu, epoch 5 | BLEU 0,1640 / ROUGE-L 0,2808 | **CLOSED** |
| **43** | `ebd8adeacf76eb39a0e35b6b63f2349ff77ddcc1259ffc8512718e978778c2d6` | 44.684 / 619 / 10.117 | Stage 2, epoch 5 (target `target_exploit_techniques`) | BLEU 0,2817 / ROUGE-L 0,3711 | **CLOSED** |
| **44** | `73818dae4f0cf8a08764d149fabd981e926afb402df374ecb86ef62d948e06f0` | 46.440 / 3.628 / 5.352 | Stage 1 resume → epoch 10 | BLEU 0,1390 / ROUGE-L 0,2563 | **CLOSED** |
| **45** | `1a6834f0330fc4458132abaa06e5db8522befa5e27c1518b503bfa4df857efff` | 52.280 / 1.591 / 1.549 | Stage 1 resume 5/6 → **epoch 30** (train/val), test chấm cuối | BLEU 0,1080 / ROUGE-L 0,2601 | **CLOSED** |
| **46** | `673531308f514afc14b1ae81bdd13c4152a405f129f3506b97f3d35d21e00afe` | 51.299 / 2.009 / 2.112 | Stage 2 v2 (`target_exploit_flow`, W2V mapping, 172 group, epoch 5) | BLEU 0,1605 / ROUGE-L 0,2259 | **CLOSED** |

## Ghi chú tránh nhầm

- **Seed 42 xuất hiện ở hai nghĩa**: (1) stratified selection của 114.560 CVE khi build dataset,
  (2) group-split T8 ở bảng trên. Chỉ nghĩa (2) là holdout.
- Seed 43 là của **Stage 2**, seed 45 là của **Stage 1 cuối** — không trộn metrics.
- Stage 1 dừng ở **epoch 30/50**, Stage 2 dừng ở **epoch 5/50** (theo protocol riêng).
- Cả 4 test đã "tiêu", kể cả khi điểm thấp. Không quay lại chỉnh decoding/epoch/checkpoint
  rồi chấm lại.
- Nếu cần thí nghiệm mới: tạo **seed ≥47** (group-disjoint, manifest + hash + mục đích ghi rõ
  **trước khi chạy**), không đụng seed 42–46.

## Artifact

| Seed | Artifact test |
|---:|---|
| 42 | `data/external/t8_full_eval_output/` |
| 43 | `data/external/t5_stage2_full_eval_output/` |
| 44 | `data/external/t5_stage1_resume_eval_output/` |
| 45 | `data/external/t5_stage1_resume6_eval_output/` |
| 46 | `data/external/t5_stage2_v2_eval_output/`; report `reports/execution/stage2-v2-eval-report-2026-12-25.md` + `stage2-v2-test-metrics-breakdown.json`; dataset `reports/execution/stage2-v2-dataset-report.json` |

Chi tiết protocol: `t5-group-split-plan.md`, `t5-stage2-protocol.md`, `t5-stage1-resume-protocol.md`.
