# Human evaluation status — 2026-12-24

**Trạng thái: NOT EVALUATED, N=0 reviewer.** Không có score sheet thật nào đã hoàn thành.
Nhóm không tự điền điểm và không dùng LLM-judge thay cho người chấm.

## Đã kiểm tra

- `reports/human-evaluation/completed/` không tồn tại → 0 submission.
- `reports/human-evaluation/reviewer-score-sheet-template.csv`: 20 dòng `P01`–`P20`,
  tất cả ô điểm/flag đều trống (`nonempty_scores = 0`).
- `artifacts/human-eval/candidate-rule-based-20261201/scores.jsonl`: 20 dòng, 0 dòng có điểm.
- `artifacts/human-eval/candidate-benchmark120-20261215/scores.jsonl`: 20 dòng, 0 dòng có điểm;
  lưu ý manifest của package này không còn khớp hash 2 file markdown
  (`reference_material.md`, `reviewer_packet.md`) nên chỉ coi là candidate, không dùng làm bằng chứng.
- `reports/execution/human-eval-partial-attempt-20261214.csv`: chỉ có header, không phải reviewer data.
- `reports/execution/human-evaluation-status-20261215.{md,json}`: vẫn `NOT_EVALUATED`, `reviewer_count: 0`.

## Gói sẵn sàng gửi 1 reviewer (pilot, không phải Table 6)

Gói tốt nhất hiện có: `reports/human-evaluation/` — 20 CVE test T8 group-disjoint, output T5 thật,
reference flow để riêng, score sheet trống.

- `pilot-dataset.csv`: 20 dòng, 20 CVE khác nhau, 17 CAPEC, provider `t5`.
- `reviewer-package-hashes.json`: đã kiểm lại 4 file — tất cả khớp SHA-256 và byte count sau khi
  chuẩn hóa CRLF/CR → LF (`pilot-dataset.csv`, `pilot-reference-key.csv`,
  `selection-manifest.json`, `reviewer-score-sheet-template.csv`).
- `reviewer-score-sheet-template.csv`: 20 dòng, 0 điểm được điền.

### Việc cần làm nếu còn thời gian trước khi nộp

1. Gửi 1 người có nền tảng an ninh mạng: `reviewer-instructions.md`, `reviewer-rubric.md`,
   `pilot-dataset.csv`, `reviewer-score-sheet-template.csv`.
2. **Không gửi** `selection-manifest.json` và `pilot-reference-key.csv` trước lượt chấm đầu
   (chứa BLEU dùng để chọn mẫu và reference flow).
3. Reviewer chấm text only; không chạy workflow/exploit.
4. Đặt file đã chấm vào `reports/human-evaluation/completed/` và chạy:
   ```powershell
   python scripts/ingest_human_scores.py `
     --input-dir reports/human-evaluation/completed `
     --out-json reports/execution/human-evaluation-results-<run-id>.json `
     --out-report reports/execution/human-evaluation-results-<run-id>.md
   ```
5. Nếu chỉ có 1 reviewer, báo cáo là **pilot evaluation — 1 reviewer**; không gọi là consensus,
   không so với 86,9% / 3 chuyên gia của paper.

## Non-claims

- N=0 reviewer tại thời điểm này.
- Không có điểm nào được tạo, ước lượng hay điền thay.
- Gói pilot 20 CVE không phải `splits.json["human_eval_20"]` của paper và không tái tạo Table 6.
- Không có kết luận nào về chất lượng luồng dựa trên đánh giá con người.
