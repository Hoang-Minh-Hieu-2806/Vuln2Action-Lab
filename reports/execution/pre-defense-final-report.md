# Báo cáo hoàn tất các phase trước bảo vệ — 2026-12-14

## Tóm tắt

Đã hoàn tất audit hiện trạng và các hạng mục ưu tiên có thể xác minh an toàn: căn giao thức input của T5 theo dữ liệu huấn luyện; bổ sung provenance checkpoint trong GUI/API; phân tích phân bố target/prediction; chuẩn bị pilot human-review 20 CVE; đồng bộ matrix, limitations và kịch bản demo. Không tải dữ liệu/checkpoint, không train, không chạy Docker, không thực thi PoC, không commit/push/merge.

Mức coverage implementation theo rubric công khai trong `paper-alignment-matrix.md`: **52.5/110 = 47.7/100**. Đây không phải tỷ lệ tái hiện khoa học. Scientific reproduction chưa được chứng minh.

## Hoàn thành và bằng chứng

- Stage 1 T5 input hiện chỉ là CVE description, khớp protocol huấn luyện được kiểm tra; CAPEC/reference context được lưu riêng. Xem `item-1-context-provenance-audit.md`.
- Local checkpoint `checkpoint-3465`: weights 891,644,712 bytes; epoch 5 / step 3465; SHA-256 weights `966d29384dc6217d429847195ee91754daa0d00f40ffd6a70e1f7881ef55fdc3`. Hash chưa bao phủ tokenizer/config/toàn thư mục; inference thực tế trong lượt này NOT RUN.
- T8 fixed-test: 8,303 rows, 18 unique prediction strings và 17 reference targets; corpus BLEU .2581, ROUGE-L F1 .2808. Row-level uniqueness không chứng minh severe collapse; per-CAPEC concentration vẫn tồn tại. Split/prediction hashes được đối chiếu trong item-2 reports.
- Decoder sweep: NOT RUN vì checkpoint gần 0.9 GB và RAM trống không đủ biên an toàn cho load/generate. Không có kết quả decode mới hoặc tuning trên test.
- Human-review pilot: 20 CVE / 17 CAPEC, output T8 có provenance, reference key tách riêng, score sheet còn trắng. Chưa có reviewer hoặc score/consensus.
- Demo freeze verifier: PASS cho artifact SIMULATED với provider `rule_based`; không phải T5 output hay Docker PASS.

## Xác minh

| Lệnh / thao tác | Kết quả |
|---|---|
| `python -m pytest -q` | 370 passed, 6 skipped, 49.23s |
| `python -m ruff check .` | PASS |
| `python -m ruff format --check .` | PASS, 292 files |
| `python -m compileall -q src gui api scripts` | PASS |
| `git diff --check` | PASS; có cảnh báo chuẩn hóa LF/CRLF ở Markdown |
| CLI `--list-samples` | PASS, 3 fixtures |
| API TestClient `POST /analysis` | HTTP 200 |
| Flask TestClient `/` và `/api/analyze` | HTTP 200; checkpoint tắt, không inference |
| `python scripts/verify_demo_freeze.py` | PASS; SIMULATED, 14 SHA entries verified |

Không chạy Docker, model inference, Kaggle, training, tải checkpoint/dataset hay PoC. API `GET /health` trả 404 trong probe thăm dò vì route không được triển khai; không tính đó là pass.

## Mức sẵn sàng

- **Engineering:** trung bình; unit/regression và API/UI smoke tốt, nhưng full dataset không có trong checkout.
- **Research:** hạn chế; thiếu protocol-aligned FLAN baseline, full SBERT benchmark, human scores, resource measurement, và inference verification hiện tại.
- **Demo:** sẵn sàng theo reference-only flow + frozen SIMULATED artifact; không gọi đây là exploit reproduction.
- **Defense:** có thể bảo vệ nếu nêu đúng khác biệt paper/local và giới hạn nêu trong `final-limitations-vi.md`.

## Việc còn lại

1. Trước báo cáo: chạy GUI reference-only theo `docs/defense/final-demo-script-vi.md`; giữ artifact frozen nguyên trạng.
2. Sau deadline: inference/decoder development-only khi có RAM an toàn; không chọn tham số theo fixed test.
3. Thu thập đánh giá độc lập thật cho 20 CVE × 3 chuyên gia; không tự điền score.
4. Hoàn thiện paper-scale dataset provenance, CAPEC independent benchmark, SBERT retrieval benchmark, FLAN-T5 và tài nguyên trên môi trường tương đương.
5. Mở rộng checkpoint hash manifest sang tokenizer/config/toàn bộ thư mục.

## Trạng thái Git

Branch `main`, HEAD gốc `1d11abb13d32f4574d1ff1b006b16397c1fbdfe4`. Thay đổi hiện vẫn nằm trong working tree, chưa commit/push/merge. File người dùng `docs/paper-progress-assessment-vi.md` được giữ nguyên.


## Evidence sprint addendum - 2026-12-15

The earlier test totals and Git state above are a historical 2026-12-14 snapshot. Current branch work is recorded in phase commits on `feat/evidence-sprint-20261218`; see `reports/execution/evidence-sprint-report.md` for current test counts and audit. Since that snapshot, a local rule-based resource measurement was completed (not comparable to A100), a human score parser was added (actual reviewers N=0), and a fixed-split FLAN-T5-base notebook was prepared but not run. The rubric remains 52.5/110 = 47.7/100.
