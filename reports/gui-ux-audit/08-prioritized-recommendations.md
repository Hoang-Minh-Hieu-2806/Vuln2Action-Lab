# 08 — Prioritized Recommendations

Ưu tiên theo mức ảnh hưởng tới demo/bảo vệ đồ án và công sức sửa. Không có thay đổi source nào được thực hiện trong audit này; đây là đề xuất cho phase sửa lỗi sau.

## P0 — Bắt buộc trước khi demo (hoặc workaround trong kịch bản demo)

| # | Việc cần làm | Liên quan | Ước lượng |
|---|---|---|---|
| P0-1 | Sửa nhãn ExploitDB thành điều kiện theo `status` (MATCHED / NO_MATCH / METADATA_UNAVAILABLE / DATA_ERROR / INVALID_CVE; semantic AVAILABLE / NO_CANDIDATE / MODEL_UNAVAILABLE / CAPEC_UNAVAILABLE / DATA_ERROR). Bỏ dòng `Label:` tĩnh. Thêm test cho NO_MATCH & missing artifacts. | GUI-01; `gui/templates/index.html:144-201`; `tests/unit/test_exploitdb_gui_integration.py` | Nhỏ (template + test) |
| P0-2 | Trước demo chạy `python gui/app.py --checkpoint .\missing-checkpoint` để tắt T5; đồng thời sửa help text/CLI cho khớp hành vi (`DEFAULT_T5_CHECKPOINT` auto-detect), và bắt exception khi khởi tạo `T5Generator` để không làm sập `create_app`. | GUI-04, GUI-05; `gui/app.py:281-292, 629-643` | Nhỏ (tài liệu + try/except); trung bình nếu đổi default sang tắt T5 (khuyến nghị) |
| P0-3 | Không dùng sample CVE giả làm nút ví dụ: sinh examples từ 9 CVE thật của retrieval benchmark hoặc bỏ nút ví dụ; thêm badge `SAMPLE (fake)` cho record từ `local_reproduction_dataset`. | GUI-03; `gui/app.py:583`, `gui/templates/index.html:60-64` | Nhỏ |
| P0-4 | Description-only: render `resolution.message`, đổi heading khỏi "CVE information", thêm badge `UNVERIFIED DESCRIPTION` (hoặc ẩn section CVE info); trả `NOT_APPLICABLE` thay vì `INVALID_CVE` cho direct ExploitDB khi không có CVE ID. | GUI-02, GUI-09; `index.html:92-110`, `exploitdb/aggregate.py:110-112` / `direct.py:125-127` | Nhỏ–trung bình |
| P0-5 | Sửa 6 ký tự `?` thành `→`/`—` trong `index.html` (dòng 26, 52, 161, 163, 199, 238). | GUI-07 | Rất nhỏ |

## P1 — Nên sửa trước khi bảo vệ / nộp báo cáo

| # | Việc cần làm | Liên quan | Ước lượng |
|---|---|---|---|
| P1-1 | Thống nhất provenance tài liệu: quyết định có giữ hiển thị snippet PoC hay không; nếu giữ, sửa footer/README/docstring/docs ghi rõ "có thể hiển thị đoạn mã PoC tham khảo read-only, không thực thi, nguồn metadata/hash"; nếu không, bỏ khối `exploit_code` trong template. Cập nhật `docs/gui-report-vi.md` theo runtime hiện tại (demo fixture + retrieval benchmark, predictions=0, technique_mappings=0). | GUI-06; `index.html:32-39, 243-245`, `README.md:250-251, 619-649`, `docs/gui-report-vi.md` | Trung bình (tài liệu) |
| P1-2 | Truyền lại `cve_id`/`description` vào template sau POST; ghi rõ score là "TF-IDF/cosine similarity score (not a probability)"; thêm `required`/validation nhẹ (không bắt buộc). | GUI-05; `gui/app.py:586-597`, `index.html:56-68, 83, 130` | Nhỏ |
| P1-3 | Sửa câu fallback generation khi không có CAPEC: chỉ nói "flow below..." nếu `selected_capec_id` tồn tại. | GUI-10; `index.html:223-236` | Rất nhỏ |
| P1-4 | Accessibility cơ bản: `role="alert"` cho error panel, `aria-live="polite"` cho vùng kết quả, `aria-describedby` cho hint, heading cho error panel; class badge theo status thay vì xanh cố định. | GUI-13; `index.html:71-75`, `style.css:48` | Nhỏ |
| P1-5 | Thêm CSS tối thiểu: `.exploit-code pre { overflow-x: auto; max-width: 100%; }`, `.result-head { flex-wrap: wrap; }`, `.badge { white-space: normal; }`, vài `@media` cho layout hẹp. | GUI-08; `gui/static/style.css` | Nhỏ |

## P2 — Cải thiện chất lượng/duy trì

| # | Việc cần làm | Liên quan | Ước lượng |
|---|---|---|---|
| P2-1 | Trả `message` riêng cho semantic `DATA_ERROR` (khác `MODEL_UNAVAILABLE`), log chi tiết exception trong loader mà không lộ dữ liệu nhạy cảm. | GUI-12; `src/vuln2action/exploitdb/aggregate.py` | Nhỏ |
| P2-2 | Tách `candidate_ranking_method` và method của selected CAPEC; hiển thị danh sách candidates khi `result.candidates` non-empty kể cả description-only; nếu dùng predictions Word2Vec, ghi rõ candidates là TF-IDF hay Word2Vec. | GUI-11; `gui/app.py:342-367, 546-550`, `index.html:131-140` | Nhỏ–trung bình (cần artifact predictions để test) |
| P2-3 | Làm rõ trên UI/health trạng thái dataset: demo fixture 3 sample + 9 CVE benchmark, predictions/technique map unavailable, ExploitDB metadata/semantic availability. Thêm `/health` fields `exploitdb_direct`, `exploitdb_semantic`, `generator`. | Vận hành/demo; `gui/app.py:613-624` | Nhỏ |
| P2-4 | Thêm loading/timeout state cho T5 (nếu bật generator): `fetch()` bất đồng bộ + spinner + timeout + thông báo lỗi rõ; hoặc tách generation sang endpoint riêng có timeout. | GUI-05, GUI-04 | Trung bình–lớn (tùy chọn cho đồ án) |
| P2-5 | Dọn tài liệu cũ: rà `docs/gui-report-vi.md` và các trích dẫn dataset paper (114.560 CVE / 69.791 predictions / 665 technique mappings) để gắn nhãn "lịch sử/paper dataset" phân biệt với runtime demo hiện tại. | GUI-06 | Nhỏ |

## Ghi chú ưu tiên theo câu hỏi demo

- **Nếu chỉ có 30 phút trước demo:** thực hiện P0-2 (workaround + help), P0-5 (`?` chars), tránh bấm nút ví dụ (P0-3), dùng kịch bản `07-demo-script.md` với cảnh báo GUI-01; không bật T5.
- **Nếu có 1 buổi sửa:** thêm P0-1, P0-3, P0-4, P1-2, P1-3.
- **Trước khi nộp/bảo vệ chính thức:** hoàn thành P0 + P1 + rà tài liệu P2-5.
