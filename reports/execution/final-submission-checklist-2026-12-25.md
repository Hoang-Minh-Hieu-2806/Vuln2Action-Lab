# Final submission checklist — 2026-12-25

## Trạng thái chính (trung thực)

| Hạng mục | Trạng thái hiện tại | Bằng chứng |
|---|---|---|
| Stage 1 T8 | BLEU 0,1640 / ROUGE-L 0,2808 trên 8.303 test; 18 output / 17 reference (scorer `evaluate_t5.py`); rescore bằng scorer dùng chung với FLAN: BLEU 0,1650 / ROUGE-L 0,2773 | `reports/execution/t8-group-split-retrain-report.md`, `reports/execution/t8-t5-rescore-metrics-20261225.json` |
| FLAN-T5-base | Train COMPLETE trên Kaggle (T8 split, 5 epoch, global step 3235, checkpoint đã verify); dataset train output ready; eval kernel `ttalgies/v2a-flan-t5-base-group-split-eval-only` đang QUEUED; **chưa có kết quả eval** | `reports/execution/flan-t5-base-protocol.md` |
| Stage 2 seed 43 (lịch sử) | BLEU 0,2817 / ROUGE-L 0,3711; collapse 32 output, 13 reference; dưới baseline đa số | `reports/execution/stage2-numeric-evaluation-2026-12-24.md` |
| Stage 2 v2 seed 46 | Train + eval COMPLETE; BLEU 0,1605 / ROUGE-L 0,2259 trên 2.112 test; dưới baseline đa số 0,5708/0,6055; 15 output/17 ref; implementation COMPLETE, chất lượng thấp | `reports/execution/stage2-v2-training-report-2026-12-25.md`, `stage2-v2-eval-report-2026-12-25.md`, `stage2-v2-test-metrics-breakdown.json` |
| Human evaluation | **N=0 reviewer**; score sheet trống | `reports/execution/human-evaluation-status-20261224.md` |
| Demo/PoC/mini-lab | Artifact 3 CVE test T8 + mini-lab tổng hợp; không chạy exploit thật | `docs/poc-demo-package-vi.md`, `artifacts/test-poc-demo/` |
| Test suite | 1000 passed, 6 skipped (1 warning cache pytest Windows) | `docs/bao-cao-do-an-vi.md`; `pytest -q --basetemp "$env:TEMP\v2a-pytest-full4"` |
| Kiểm tra gần nhất | `verify_demo_freeze.py` PASS; SHA-256 artifact demo khớp | `artifacts/test-poc-demo/` |

## Có thể gửi ngay cho 1 reviewer (pilot, không phải Table 6)

`artifacts/human-eval/reviewer-packet-t8test-20-20261225.zip` — gồm 20 CVE test T8,
generated flow thật, rubric, instructions và score sheet trống. **Không** gồm
reference key / selection manifest. SHA-256 zip: `0cad92bc…7ea0`.

Sau khi reviewer trả sheet, đặt vào `reports/human-evaluation/completed/` và chạy:
```powershell
python scripts/ingest_human_scores.py `
  --input-dir reports/human-evaluation/completed `
  --out-json reports/execution/human-evaluation-results-<run-id>.json `
  --out-report reports/execution/human-evaluation-results-<run-id>.md
```
Chỉ báo cáo là **pilot evaluation — 1 reviewer**.

## Việc còn chờ

1. Không còn việc Kaggle bắt buộc cho Stage 2 v2: train + eval seed 46 đã COMPLETE,
   artifact đã tải/verify; `paper-alignment-matrix.md` đã cập nhật implementation COMPLETE.
2. Human evaluation: chỉ cập nhật khi có score sheet thật; không tự điền (hiện N=0).
3. FLAN-T5-base train đã COMPLETE (`ttalgies/v2a-flan-t5-base-group-split-train-only`),
   dataset train output đã tạo và eval kernel `ttalgies/v2a-flan-t5-base-group-split-eval-only`
   đang QUEUED; khi eval xong phải tải output, import/rescore bằng cùng scorer rồi mới
   cập nhật ma trận. Tùy chọn: chuẩn bị định dạng nộp docx/pdf; rehearse demo.

## Không được ghi khi chưa có bằng chứng

- Không nói Stage 2 vượt baseline: kết quả thật thấp hơn baseline (0,1605/0,2259 vs 0,5708/0,6055).
- Không nói Stage 2 hoàn thành chất lượng paper hay tái tạo Table 5.
- Không nói human evaluation đã làm / có 3 chuyên gia.
- Không nói paper đã được tái tạo đầy đủ.
