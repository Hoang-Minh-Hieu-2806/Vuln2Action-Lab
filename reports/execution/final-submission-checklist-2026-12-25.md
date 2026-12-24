# Final submission checklist — 2026-12-25

## Trạng thái chính (trung thực)

| Hạng mục | Trạng thái hiện tại | Bằng chứng |
|---|---|---|
| Stage 1 T8 | BLEU 0,1640 / ROUGE-L 0,2808 trên 8.303 test; 18 output / 17 reference | `reports/execution/t8-group-split-retrain-report.md` |
| Stage 2 seed 43 (lịch sử) | BLEU 0,2817 / ROUGE-L 0,3711; collapse 32 output, 13 reference; dưới baseline đa số | `reports/execution/stage2-numeric-evaluation-2026-12-24.md` |
| Stage 2 v2 seed 46 | Code + dataset + split đã xong; kernel train đang chạy; **chưa có metric** | `reports/execution/stage2-v2-preparation-2026-12-24.md`; `docs/evaluation/t5-stage2-protocol.md` |
| Human evaluation | **N=0 reviewer**; score sheet trống | `reports/execution/human-evaluation-status-20261224.md` |
| Demo/PoC/mini-lab | Artifact 3 CVE test T8 + mini-lab tổng hợp; không chạy exploit thật | `docs/poc-demo-package-vi.md`, `artifacts/test-poc-demo/` |
| Test suite | 999 passed, 6 skipped; test mapper TF-IDF pass riêng | `docs/bao-cao-do-an-vi.md` |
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

1. Kernel train `ttalgies/v2a-t5-stage2-v2-train-only` (RUNNING) → tải output,
   tạo dataset `ttalgies/v2a-stage2-v2-seed46-train-output`.
2. Push kernel eval `ttalgies/v2a-t5-stage2-v2-eval-only` → tải artifact test seed 46,
   kiểm hash/membership (2.112/2.112 test) → chạy
   `scripts/analyze_stage2_predictions.py` → cập nhật matrix/report.
3. Human evaluation: chỉ cập nhật khi có score sheet thật; không tự điền.

## Không được ghi khi chưa có bằng chứng

- Không nói Stage 2 đã `COMPLETE` khi chưa có metric seed 46.
- Không nói Stage 2 vượt baseline nếu chưa tính baseline cùng protocol.
- Không nói human evaluation đã làm / có 3 chuyên gia.
- Không nói paper đã được tái tạo đầy đủ.
