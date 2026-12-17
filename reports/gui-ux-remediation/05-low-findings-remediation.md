# 05 — Low Findings Remediation (GUI-07 … GUI-13)

## GUI-07 — Ký tự `?` thay cho mũi tên/em dash

**Root cause:** template cũ chứa ASCII `?` tại 6 vị trí text.

**Patch:** `gui/templates/index.html` dùng UTF-8 `→` / `—`:
`CVE → CWE → CAPEC → execution flow`, `— {{ exploit_id }}`, `NO DIRECT EDB MATCH — …`,
`Direct mapping unavailable — …`, `Semantic mapping unavailable — …`,
`Technique → ExploitDB mapping…`.

**Test:** `test_rendered_html_uses_correct_arrows_and_dashes` — HTML runtime có
`CVE → CWE → CAPEC → execution flow`; template raw không có `" ? "` hoặc `"? {{"`.

**Kết quả: FIXED.**

---

## GUI-08 — CSS thiếu responsive/long-text handling

**Root cause:** `.exploit-code` không có rule; `<pre>` có thể tràn; `.result-head` không wrap;
`.badge` nowrap; không media query.

**Patch:** `gui/static/style.css`:

- `.result-head { flex-wrap: wrap; }`, `.badge { white-space: normal; max-width: 100%; }`
- `overflow-wrap: anywhere` cho heading/panel/provenance/candidate/technique/warning
- `.exploit-code pre { overflow-x: auto; max-width: 100%; }`
- `@media (max-width: 700px)` giảm padding/font, provenance 1 cột
- `:focus-visible` outline rõ; `.skip-link` focus hiển thị.

**Test:** `test_static_loading_timeout_and_accessibility_contract` assert các rule CSS.
**Hạn chế:** chưa đo overflow thực tế bằng browser/viewport thật.

**Kết quả: FIXED** (source + static test); responsive runtime chưa browser-verified.

---

## GUI-09 — Description-only hiển thị direct ExploitDB là `INVALID_CVE`

**Root cause:** `build_exploitdb_view(cve_id="")` → backend `DirectCveMapper` trả `INVALID_CVE`
(“Not a CVE-YYYY-NNNN identifier.”), dù người dùng chưa nhập CVE.

**Patch (GUI presentation, backend unchanged):** `gui/app.py` sau khi build view, nếu
`description_only` thì đổi bản presentation thành `NOT_APPLICABLE` + message “No CVE ID was supplied;
a direct ExploitDB CVE match is not applicable to a description-only input.” Template có badge
`NOT APPLICABLE` và message riêng. Không sửa `DirectCveMapper`.

**Test:** `test_description_only_is_marked_unverified_and_not_invalid_cve` — API
`direct_cve_mapping.status == "NOT_APPLICABLE"`, HTML không có `INVALID_CVE`, có `NOT APPLICABLE`.

**Kết quả: FIXED** (GUI presentation). Ghi chú: backend/FastAPI vẫn có semantics riêng cho empty
CVE id; nếu muốn đồng nhất toàn hệ thống cần patch backend ở phase khác.

---

## GUI-10 — Câu fallback generation mâu thuẫn khi không có CAPEC

**Root cause:** template luôn render “The flow below is a CAPEC reference flow…” trong nhánh không có
generated flow, kể cả khi `selected_capec_id` rỗng; ngay sau đó lại nói không có reference flow.

**Patch:** `gui/templates/index.html` tách 3 nhánh:

- có `generated_flow` → generated flow;
- `elif result.selected_capec_id` → “No generated flow is available. The flow below is a CAPEC
  reference flow, not T5 output.”;
- `else` → “No generated flow is available and no CAPEC reference flow exists because CAPEC mapping
  is unavailable.”

**Test:** `test_direct_and_semantic_badges_are_independent` (CVE-2017-5638, không CAPEC) assert câu
“no CAPEC reference flow exists…” và **không** có câu “The flow below is a CAPEC reference flow”;
`test_missing_explicit_checkpoint_does_not_fall_back_to_default` assert câu reference flow khi có
CAPEC.

**Kết quả: FIXED.**

---

## GUI-11 — Ranking metadata không nhất quán; description-only ẩn candidates

**Root cause:** GUI cũ tự chọn/đè `selected_id` bằng precomputed Word2Vec nhưng vẫn ghi
`candidate_ranking_method` TF-IDF; template bọc candidate list trong `capec_mapping.evidence`
(rỗng với description-only) nên candidates bị ẩn.

**Patch:**

- `gui/app.py` bỏ việc tự đè ranking; selection lấy từ `SharedCapecService` (C.4.1) và
  `candidate_details` copy **toàn bộ row** contract + alias cũ `cwe_ids`/`evidence_sources`.
- `method`/`capec_mapping.method`/`candidate_ranking_method` đều là `ranking_method` thực tế đang
  dùng; không hardcode “TF-IDF”/“Word2Vec”.
- `gui/templates/index.html` candidate list điều kiện bằng `{% if result.candidates %}` (không dùng
  `evidence`), nên description-only vẫn hiện top candidates; mỗi row hiển thị rank/score/
  `ranking_method`/`is_direct_relationship`/`related_cwe_ids`/`relationship_source`/
  `relationship_type`/`description`/`explanation` từ backend; header/summary dùng
  `capec_selection.ranking_method`; candidate count ghi “showing N of M”.

**Test:** `test_capec_selection_contract_fields_render_without_override` — method khớp
`capec_selection.ranking_method`, `shared_selection == capec_selection`, candidate description/
explanation/direct tag/provenance render; `test_description_only_is_marked_unverified_and_not_invalid_cve`
— description-only có “Candidates ranked by” + method thật + top candidate.

**Kết quả: FIXED** (source + test). Ranking policy vẫn UNDECIDED — GUI không chọn policy thay backend.

---

## GUI-12 — Semantic `DATA_ERROR` message chung chung

**Root cause:** `load_semantic_index()` trả `DATA_ERROR` khi manifest/hash/JSON hỏng nhưng
`build_exploitdb_view()` dùng message cố định “No valid precomputed Word2Vec mapping is available.”,
giống tình huống thiếu model.

**Patch (presentation):** `gui/templates/index.html` nhánh `DATA_ERROR` hiển thị badge
`SEMANTIC MAPPING DATA ERROR` + câu: artifact “failed manifest/hash/format validation. Rebuild the
mapping artifacts and verify mapping_manifest.json; this is a data-integrity failure, not merely a
missing model.” Nhánh `MODEL_UNAVAILABLE` giữ thông điệp riêng. Không sửa backend (ngoài scope).

**Test:** `test_semantic_data_error_message_is_specific` — tạo file mapping tồn tại nhưng thiếu
`mapping_manifest.json` ⇒ API `status=DATA_ERROR`; HTML có badge DATA ERROR + câu integrity, không có
badge candidate success.

**Kết quả: FIXED** ở GUI. **Gap backend còn lại:** message JSON gốc vẫn generic; đề xuất backend trả
message riêng cho `DATA_ERROR` trong phase sau (xem `01-c4-integration-audit.md` §3).

---

## GUI-13 — Accessibility cơ bản còn thiếu

**Root cause:** error panel không `role=alert`/heading; không `aria-live`; hint không
`aria-describedby`; không skip link/focus style; badge chỉ khác màu.

**Patch:**

- `gui/templates/index.html`: `lang="en"`, viewport, skip link `#main-content`, `<main
  id="main-content">`; label `for` + `aria-describedby` cho CVE/description/form hint; error panel
  `role="alert" aria-live="assertive"` + heading; result section `aria-live="polite"
  aria-label="Analysis result"`; status region `role="status" aria-live="polite"`;
  `aria-busy` do JS cập nhật; badge có text trạng thái rõ (không chỉ màu) và class màu riêng
  (`badge-fake/benchmark/live/warn/err/unverified/direct/neutral`).
- `gui/static/style.css`: `:focus-visible` outline, skip-link focus, warning/unverified styling.

**Test:** `test_static_loading_timeout_and_accessibility_contract` assert skip link, landmarks,
label/aria-describedby, role alert/status, aria-live, focus-visible, badge text classes.
**Hạn chế:** chưa kiểm chứng bằng screen reader/browser thật (D.1 không chạy browser automation).

**Kết quả: FIXED** (source + static test); a11y runtime chưa screen-reader-verified.

---

## Tổng hợp low findings

| ID | Nội dung | Trạng thái | Bằng chứng test |
|---|---|---|---|
| GUI-07 | `?` → `→`/`—` | FIXED | `test_rendered_html_uses_correct_arrows_and_dashes` |
| GUI-08 | CSS responsive/overflow | FIXED (source/static) | `test_static_loading_timeout_and_accessibility_contract` |
| GUI-09 | Description-only ≠ INVALID_CVE | FIXED | `test_description_only_is_marked_unverified_and_not_invalid_cve` |
| GUI-10 | Fallback generation text | FIXED | `test_direct_and_semantic_badges_are_independent` |
| GUI-11 | Ranking metadata/candidates | FIXED | `test_capec_selection_contract_fields_render_without_override` |
| GUI-12 | DATA_ERROR message | FIXED (GUI); backend message gap ghi nhận | `test_semantic_data_error_message_is_specific` |
| GUI-13 | Accessibility cơ bản | FIXED (source/static) | `test_static_loading_timeout_and_accessibility_contract` |
