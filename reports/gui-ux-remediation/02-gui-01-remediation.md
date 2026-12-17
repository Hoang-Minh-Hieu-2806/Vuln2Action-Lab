# 02 — GUI-01 Remediation (ExploitDB status labels)

## Finding (D.0, High)

`gui/templates/index.html` luôn render hai dòng tĩnh:

- `<p><strong>Label:</strong> DIRECT CVE MATCH</p>`
- `<p><strong>Label:</strong> WORD2VEC SEMANTIC CANDIDATE</p>`

bất kể `direct_cve_mapping.status` / `technique_semantic_mapping.status`. Vì vậy HTML có thể vừa
hiển thị “DIRECT CVE MATCH” vừa hiển thị `NO_MATCH`, `METADATA_UNAVAILABLE`, `MODEL_UNAVAILABLE`
hoặc `INVALID_CVE`. Không có CSS che; đây là logic presentation sai.

## Root cause

- Nhãn tĩnh nằm ngoài mọi điều kiện status trong template.
- Test cũ (`tests/unit/test_exploitdb_gui_integration.py:68-69`) chỉ assert chuỗi label có mặt,
  nên không phát hiện sai trạng thái.

## Patch (GUI-only)

`gui/templates/index.html` (direct section, khoảng dòng 235-280):

- Bỏ hoàn toàn dòng “Label:” tĩnh.
- Badge theo `direct.status`:
  - `MATCHED` → `DIRECT CVE MATCH EVIDENCE (metadata only)`
  - `NO_MATCH` → `NO DIRECT CVE MATCH`
  - `NOT_APPLICABLE` → `NOT APPLICABLE`
  - `METADATA_UNAVAILABLE` → `METADATA UNAVAILABLE`
  - `DATA_ERROR` → `DATA ERROR`
  - `INVALID_CVE` → `INVALID CVE ID`
  - khác → badge warning với status thật
- Body chỉ hiển thị match list/hash khi `MATCHED`; mỗi nhánh còn lại có message riêng
  (`NO DIRECT EDB MATCH`, “missing metadata, not a NO_MATCH”, “failed manifest/hash/format
  validation”, …). Không có CSS ẩn phần tử, không đổi `direct_cve_mapping.status`.

`gui/templates/index.html` (semantic section, khoảng dòng 283-340):

- Badge theo `semantic.status`:
  - `AVAILABLE` → `WORD2VEC SEMANTIC CANDIDATES (similarity only — not verified exploits)`
  - `NO_CANDIDATE_ABOVE_THRESHOLD` → `NO SEMANTIC CANDIDATE ABOVE THRESHOLD`
  - `CAPEC_UNAVAILABLE` → `SEMANTIC MAPPING NOT APPLICABLE — NO CAPEC TECHNIQUE TEXT`
  - `MODEL_UNAVAILABLE` → `SEMANTIC MODEL UNAVAILABLE`
  - `DATA_ERROR` → `SEMANTIC MAPPING DATA ERROR`
  - khác → `SEMANTIC MAPPING STATUS: <status>`
- Không render danh sách candidate nếu status không có candidate; mỗi trạng thái có message riêng.
- Direct và semantic là hai `<section>` độc lập, `data-status` giữ status backend; không gộp
  confidence/score.

Ngoài ra `gui/app.py` giữ nguyên status backend; chỉ thêm nhánh presentation
`description-only → NOT_APPLICABLE` (xem GUI-09) và không đổi status nào khác.

## Test

- Cập nhật `tests/unit/test_exploitdb_gui_integration.py`:
  - `expect_semantic=True` ⇒ có badge `WORD2VEC SEMANTIC CANDIDATES`.
  - `expect_semantic=False` (CVE-2017-5638) ⇒ **không** có badge đó; HTML chứa đúng status
    `CAPEC_UNAVAILABLE`; vẫn có `DIRECT CVE MATCH EVIDENCE`.
- Thêm trong `tests/unit/test_gui_remediation.py`:
  - `test_direct_and_semantic_badges_are_independent` — CVE-2017-5638: direct MATCHED, semantic
    CAPEC_UNAVAILABLE; không có “Label:”, không có badge semantic success, câu fallback flow đúng.
  - `test_no_match_is_not_rendered_as_direct_match` — CVE-2022-22965: `NO_MATCH` + badge
    `NO DIRECT CVE MATCH`, không có `DIRECT CVE MATCH EVIDENCE`.
  - `test_metadata_unavailable_is_distinct_from_no_match` — thiếu metadata: badge
    `METADATA UNAVAILABLE`, không có NO_MATCH/direct match.
  - `test_semantic_data_error_message_is_specific` — artifact hỏng: `SEMANTIC MAPPING DATA ERROR`,
    không có badge candidate success.
  - `test_no_result_sections_rendered_for_errors` — lỗi input không render section kết quả.

## Kết quả

- `tests/unit/test_exploitdb_gui_integration.py`: 6 passed.
- `tests/unit/test_gui_remediation.py`: 20 passed.
- Regression D.1: **330 passed / 0 failed / 0 skipped / 0 deselected**.
- Runtime kiểm chứng bằng Flask test client + fixture/mock; **không** chạy browser thật.

**Trạng thái: FIXED** (source + test). Không còn nhãn ExploitDB tĩnh; nhãn/badge phản ánh đúng
status backend; direct và semantic độc lập.
