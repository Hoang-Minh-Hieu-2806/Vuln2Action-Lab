# Tóm tắt audit toàn diện

Ngày audit: 2026-12-14
Repository: `Vuln2Action-Lab`
Commit được audit: `c8002da7268767e84d60c833dd3dcfb167d14978` (`main`, đồng bộ `origin/main`).

## Kết luận

Đồ án có các khối kỹ thuật đáng kể: catalog CAPEC/CWE, chọn CAPEC bằng TF-IDF, pipeline/API/CLI offline, GUI Flask, T5 fine-tuning/inference code, retrieval/mapping ExploitDB và harness đánh giá. Tuy nhiên, **chưa có một pipeline paper-faithful end-to-end đã được chứng minh**. Các stage vẫn rời nhau; dữ liệu reproduction hiện có trong fixture chỉ gồm 3 CVE; SBERT runtime bị chặn vì thiếu `sentence-transformers`/model; một lượt T5 local thật đã chạy nhưng output không tạo được cấu trúc Explore/Experiment/Exploit có ích.

Tuyên bố nên dùng khi bảo vệ: “đã hiện thực một số kỹ thuật chính và demo engineering offline; kết quả hiện có chưa tương đương protocol/scientific reproduction của paper.” Không nên tuyên bố đã tái hiện paper, đã sinh exploit chạy được, hoặc đạt 90% reproduction.

## Trạng thái bằng chứng

- Inventory gồm 38 năng lực nguyên tử: VERIFIED 9; PARTIALLY VERIFIED 11; TESTED-LIMITED 5; IMPLEMENTED—NOT VERIFIED 4; NOT IMPLEMENTED 4; MOCK / PLACEHOLDER 2; NOT AVAILABLE 1; BLOCKED 1; FALLBACK ONLY 1. Chi tiết và căn cứ tại `02-feature-inventory.md`.
- Fresh local run: 369 tests passed (10.18s) trên phạm vi không khởi chạy Docker và loại test GUI có thể nạp checkpoint 891 MB; Ruff check/format và compileall pass.
- Frozen demo verifier pass: 14 SHA-256 entries; verdict vẫn `SIMULATED`, provider `rule_based`.
- Một T5 inference thực tế bằng checkpoint local `models/t5-capec-flows` đã decode text, nhưng output chỉ có một bước `review` với nội dung lặp; thiếu cả ba phase. Đây là kiểm chứng load/decode, không phải kết quả chất lượng hay paper reproduction.
- Lab artifact `artifacts/demo/cve-001/.../report.json` và `validator/validation.json` ghi `PASS` trong một lần chạy toy lab đã lưu từ trước. Không có lab nào được chạy trong audit này. Demo freeze khác ghi `SIMULATED`.
- GitHub Actions run #61, run ID `49328779520`, commit cùng SHA, có ba job thành công, gồm Docker lab integration và teardown. Đây là bằng chứng CI từ runner từ xa, không phải local Docker execution.

## Readiness

| Khía cạnh | Đánh giá | Căn cứ |
|---|---|---|
| Engineering | Khá cho demo offline; một số stage có code và test | 369 local tests, API/GUI/CLI smoke, static checks |
| Research | Hạn chế | 3-record fixture; comparability; SBERT/human study/FLAN thiếu |
| Demo | Sẵn sàng nếu giới thiệu đúng phạm vi | GUI reference-only + frozen SIMULATED; có thể trình bày T5 output lỗi như phân tích hạn chế |
| Defense | Có thể bảo vệ trung thực | Nêu rõ dữ liệu nhỏ, output T5, khác biệt paper, lab verdict |

Không tính một tỷ lệ phần trăm tổng thể: chưa có một rubric chung được xác định trước và các rubric cũ dùng mẫu số khác nhau (47.7/100 và 68.0%).
