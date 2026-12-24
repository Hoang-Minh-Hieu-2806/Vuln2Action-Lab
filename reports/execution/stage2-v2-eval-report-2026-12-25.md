# Stage-2 v2 evaluation report — seed 46 test (2026-12-25)

Kernel `ttalgies/v2a-t5-stage2-v2-eval-only` version 2: **COMPLETE**.
Test seed 46 được chấm **đúng 1 lần**; không tune lại sau khi chấm.

## Artifact và kiểm chứng

- Metrics: `reports/execution/stage2-v2-eval-metrics.json`
- Manifest: `reports/execution/stage2-v2-eval-manifest.json`
- Status: `reports/execution/stage2-v2-eval-status.json`
- Phân tích: `reports/execution/stage2-v2-test-metrics-breakdown.json`
- 2.112/2.112 prediction thuộc **test** seed 46; 0 train, 0 validation, 0 missing.
- Hash `metrics.json`, `predictions.jsonl`, `eval_status.json` khớp `eval_manifest.json`
  (raw bytes).
- Input test SHA-256 `5dc92d99…0ebb` khớp `flow_test.jsonl` của bản Kaggle
  `ttalgies/v2a-stage2-v2-seed46-split`.
- Checkpoint: `final/model.safetensors` SHA-256 `1ec41a66…d111` (đã verify lúc train).

## Metric chính

| Metric | Giá trị |
|---|---:|
| Sentence BLEU | **0,1605** |
| Corpus BLEU | 0,1676 |
| ROUGE-1 F1 | 0,3240 |
| ROUGE-2 F1 | 0,1365 |
| ROUGE-L F1 | **0,2259** |
| Rows | 2.112 |

Tính lại cục bộ bằng `evaluation/generation/metrics.py`: sentence BLEU 0,1617;
corpus BLEU 0,1696; ROUGE-1 0,3035; ROUGE-2 0,1312; ROUGE-L 0,2166 (chênh lệch nhỏ
do implementation/tokenizer).

## So với baseline và seed 43

| Hệ | Sentence BLEU | ROUGE-L F1 |
|---|---:|---:|
| Stage 2 v2 seed 46 (model) | **0,1605** | **0,2259** |
| Majority-reference baseline seed 46 | **0,5708** | **0,6055** |
| Stage 2 seed 43 cũ (tham khảo, khác target) | 0,2817 | 0,3711 |

**Kết luận trung thực:** Stage 2 v2 thấp hơn baseline đa số rất xa và thấp hơn
seed 43 cũ. Việc target `target_exploit_flow` dài hơn (mean 206 từ, max 512 token)
và dữ liệu test chỉ có 17 reference không giúp model vượt baseline; không được
dùng kết quả này để tuyên bố cải thiện chất lượng.

## Collapse và phase

- Unique predictions: **15 / 2.112**; unique references: 17; exact match: **0**.
- Top-1 prediction: **744 rows (35,23%)**; top-5: 91,15%. Top-1 reference: 1.164 rows
  (**55,11%**); top-5: 89,35%.
- 1.368/2.112 prediction có đủ 3 phase marker đúng thứ tự; **744 prediction
  (35,23%) thiếu hẳn phase Exploit** (chỉ có Explore + Experiment).
- Parser `stage2.py` non-empty: Explore 2.112; Experiment 2.112; Exploit 828.
- Chia phase (cả prediction và reference cùng non-empty):
  - Explore: BLEU 0,1758 / ROUGE-L 0,2480 (n=1.674)
  - Experiment: BLEU 0,1298 / ROUGE-L 0,1880 (n=1.994)
  - Exploit: BLEU 0,0426 / ROUGE-L 0,1492 (n=799)

## Đánh giá trạng thái implementation

Các phần implementation của §2.3 p.7 đã có code + direct evidence:
technique extraction giữ thứ tự, TF-IDF vs Word2Vec comparison, mapping
description-only, target `target_exploit_flow`, split seed 46 `GROUP_DISJOINT`,
train + eval artifact có hash. Tuy nhiên:
- Đây là **implementation coverage**, không phải tái tạo chất lượng paper;
  BLEU 0,1605 << 0,7589 và dưới baseline đa số.
- Mapping là semantic similarity, không phải `verified_mapping`.
- Không phải human evaluation; N=0 reviewer.
- Không dùng metric này để nói model tốt hơn Stage 1/Stage 2 cũ hay paper.
