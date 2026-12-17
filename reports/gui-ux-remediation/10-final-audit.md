# 10 — Final Audit (Phase D.1 — GUI/UX Remediation & Post-C.4.1 Integration)

## 1. Verdict

**COMPLETE** (trong scope Phase D.1: GUI/template/CSS/JS, GUI tests, docs GUI, deliverables
`reports/gui-ux-remediation/`).

Không phải COMPLETE cho: browser rehearsal/Playwright/screen-reader/responsive thực tế, T5
inference thật, full dataset 114.560 CVE, ranking quality/policy, backend message refinements.

## 2. Đối chiếu GUI-01 … GUI-13

| ID | Finding D.0 | Trạng thái | Bằng chứng (source + test) | Ghi chú kiểm chứng |
|---|---|---|---|---|
| GUI-01 | Label ExploitDB tĩnh luôn hiện | **FIXED** | `index.html` badge theo `direct.status`/`semantic.status`; `test_gui_remediation.py::test_direct_and_semantic_badges_are_independent`, `…no_match_is_not_rendered_as_direct_match`, `…metadata_unavailable_is_distinct_from_no_match`, `…no_result_sections_rendered_for_errors`; `test_exploitdb_gui_integration.py` (cập nhật) | Flask client + template; chưa browser |
| GUI-02 | Description-only bị gọi “CVE information”, mất cảnh báo unverified | **FIXED** | `index.html` nhánh `record_kind=='description_only'`; `app.py` `input_mode`/`record_kind`; `test_description_only_is_marked_unverified_and_not_invalid_cve` | Flask client; không sinh CVE ID giả |
| GUI-03 | Nút ví dụ là fake sample; fake không có badge | **FIXED** | `app.py` `BENCHMARK_CVE_EXAMPLES`/`_load_benchmark_examples`; `index.html` badge theo `record_kind`; `test_form_examples_are_real_benchmark_cves_not_fake_samples`, `test_fake_and_benchmark_records_have_distinct_provenance_badges` | 4 CVE thật từ `retrieval_benchmark.json`; 3 fixture giả vẫn truy cập được và dán nhãn |
| GUI-04 | T5 auto-wire từ `DEFAULT_T5_CHECKPOINT` | **FIXED** | `app.py` explicit modes; `test_default_mode_never_imports_or_constructs_t5` (spy import + constructor), `test_explicit_checkpoint_enables_spy_generator`, `test_explicit_env_checkpoint_is_honoured`, `test_missing_explicit_checkpoint_does_not_fall_back_to_default`, `test_enable_generation_false_disables_even_with_checkpoint`, `test_incomplete_explicit_checkpoint_is_unavailable` | Chỉ spy/module giả; không load/chạy T5 thật |
| GUI-05 | Thiếu loading/timeout, mất input khi lỗi, score ghi “score” | **FIXED** | `app.js` (AbortController 120 s, pending guard, FormData, aria-busy), `index.html` `data-timeout-ms`, `app.py` giữ `input_cve_id`/`input_description`; `test_static_loading_timeout_and_accessibility_contract`, `test_no_result_sections_rendered_for_errors`, `test_fake_and_benchmark_records_have_distinct_provenance_badges` | **Chưa browser test** JS; timeout/loading mới được kiểm tĩnh + server fallback test |
| GUI-06 | Render raw PoC snippet; docs/footer nói ngược | **FIXED** | `index.html` bỏ `code.snippet`/`<pre>`, metadata + withheld; `docs/gui-report-vi.md`, README, footer cập nhật; `test_raw_poc_snippet_is_not_rendered_in_template`, `test_gui_doc_matches_current_checkout_runtime`, `test_gui.py::test_gui_displays_reference_poc_warning_and_omits_empty_code` | API nội bộ vẫn giữ snippet để provenance (không render, không thực thi) |
| GUI-07 | Ký tự `?` thay `→`/`—` | **FIXED** | `index.html` UTF-8 `→`/`—`; `test_rendered_html_uses_correct_arrows_and_dashes` | — |
| GUI-08 | CSS thiếu responsive/long-text | **FIXED** | `style.css` flex-wrap, overflow-wrap, `overflow-x:auto`, `@media (max-width:700px)`; `test_static_loading_timeout_and_accessibility_contract` | Kiểm tĩnh; **chưa đo layout trong browser/viewport** |
| GUI-09 | Description-only hiển thị direct `INVALID_CVE` | **FIXED** | `app.py` presentation-only `NOT_APPLICABLE`; `test_description_only_is_marked_unverified_and_not_invalid_cve` | Chỉ GUI presentation; backend/FastAPI giữ semantics cũ (ngoài scope) |
| GUI-10 | Fallback text generation mâu thuẫn khi không có CAPEC | **FIXED** | `index.html` 3 nhánh; `test_direct_and_semantic_badges_are_independent` | — |
| GUI-11 | Ranking metadata không nhất quán; candidates bị ẩn | **FIXED** | `app.py` copy full row + aliases, bỏ override; `index.html` dùng `result.candidates`, method thật; `test_capec_selection_contract_fields_render_without_override`, `test_description_only_…` | Ranking policy vẫn UNDECIDED |
| GUI-12 | Semantic `DATA_ERROR` message chung chung | **FIXED** (GUI) | `index.html` nhánh `DATA_ERROR` message integrity; `test_semantic_data_error_message_is_specific` | **Backend gap:** JSON `message` vẫn generic (“No valid precomputed Word2Vec mapping is available.”) — đề xuất patch backend riêng |
| GUI-13 | Accessibility cơ bản còn thiếu | **FIXED** | skip-link, banner/main, label `for`, `aria-describedby`, `role=alert/status`, `aria-live`, `:focus-visible`, badge có text; `test_static_loading_timeout_and_accessibility_contract` | Kiểm source/test; **chưa screen-reader thật** |

Không có mục nào ở trạng thái NOT_FIXED/BLOCKED/NOT_REPRODUCED/PARTIALLY_FIXED.

## 3. Tích hợp C.4.1 (Shared CAPEC Service)

- `capec_selection` + `capec_mapping.shared_selection` được render trung thực: status, message,
  method thật, candidate_count, rank/score, `is_direct_relationship`, `related_cwe_ids`,
  `relationship_source/type`, `explanation`, `warnings`, `limitations`, `source_provenance`.
- Không hardcode method/policy; không biến score thành probability/confidence; không biến prediction
  thành ground truth; `SOURCE_UNAVAILABLE`/`MAPPING_UNAVAILABLE` không hiện như success.
- Bằng chứng: `test_capec_selection_contract_fields_render_without_override`,
  `test_source_unavailable_capec_status_is_not_success`, `test_capec_shared_api_contract.py` (100).
- Contract gaps ghi tại `01-c4-integration-audit.md` §3 (unavailable selection payload GUI tự dựng;
  semantic `DATA_ERROR` message; legacy candidates chỉ top 12; description-only `NOT_APPLICABLE`;
  ranking policy UNDECIDED).

## 4. Test & chất lượng

- 330 passed / 0 failed / 0 skipped / 0 deselected (15 file, 73.17 s) — xem `08-test-results.md`.
- Chạy lại sau lượt format ngoài: **330 passed** (72.07 s), JUnit parse 330/0/0/0
  (`evidence/pytest-d1-scope-postformat.*`).
- Ruff pass trên 4 file Python D.1; `git diff --check` sạch (chỉ cảnh báo LF→CRLF của Git).
- Không chạy: Docker, T5 load/inference thật, training, download, NVD live, exploit/PoC, heavy
  benchmark, browser/Playwright/screen reader.

## 5. Provenance / an toàn

- Không sửa backend, dataset, benchmark, checkpoint (xác nhận bằng hash + `git diff HEAD`).
- Không render raw PoC; API audit payload giữ nguyên dữ liệu gốc; không thực thi gì.
- Không có `|safe`/`innerHTML`/network ngoài same-origin fetch.
- Chi tiết: `06-security-and-provenance-review.md`.

## 6. Sự cố ngoài scope phải báo chủ repo

- Commit `74d7dffe1cf9c33ef7490e990d95e75ae6ab526e` (“Close shared CAPEC service validation”,
  14:13:49 +07) do tiến trình **khác** tạo, gom C.4.1 cùng `gui/app.py` D.1; D.1 không chạy
  commit/push/reset và không tự revert. Chi tiết `09-regression-audit.md` §1.
- 13 file output tạm `c41-*` trong `reports/capec-shared-service/` không còn trên đĩa (không do D.1
  xóa).
- Tiến trình Codex khác (PID 10096) đang chạy trong lúc D.1 hoàn tất: chạy `ruff format` trên 18
  file Python (gồm 3 file test D.1, chỉ đổi định dạng/BOM), `git add` chúng, và sửa tiếp 2 file
  `reports/capec-shared-service/` lúc 14:32. D.1 không thực hiện các thao tác này; test được chạy
  lại sau đó (330 passed). Working tree có thể còn thay đổi sau khi báo cáo đóng. Chi tiết
  `09-regression-audit.md` §7.

## 7. Hạn chế & việc nên làm tiếp

1. Browser rehearsal (Playwright hoặc thủ công) cho GUI-05/08/13 và kịch bản demo 6 bước.
2. Screen-reader/axe audit cho accessibility.
3. Backend patch (phase riêng): message riêng cho semantic `DATA_ERROR`; thống nhất semantics
   description-only cho direct CVE match; helper cho unavailable `CapecSelection`.
4. Quyết định ranking policy (hiện UNDECIDED) và đánh giá chất lượng ranking nếu cần.
5. Chạy full repository suite trước khi merge; hiện chỉ 15 file liên quan.
6. Chủ repo xử lý việc commit `74d7dff` trộn file D.1 nếu muốn lịch sử sạch.
