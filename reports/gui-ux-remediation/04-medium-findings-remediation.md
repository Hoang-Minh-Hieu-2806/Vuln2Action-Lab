# 04 — Medium Findings Remediation (GUI-02, GUI-03, GUI-05, GUI-06)

## GUI-02 — Description-only bị hiển thị như “CVE information”, ẩn cảnh báo unverified

### Root cause
Template luôn dùng heading “CVE information” và “ID: (description input)”; `resolution.message`
(“No CVE ID was supplied; the description is unverified user input.”) chỉ có trong JSON, không render.

### Patch
`gui/templates/index.html`:

- Nhánh `result.record_kind == 'description_only'`:
  - badge `UNVERIFIED DESCRIPTION — no CVE record`;
  - heading `Description-only input (not a resolved CVE record)`;
  - section `Input — USER-PROVIDED DESCRIPTION (unverified)` thay cho “CVE information”;
  - hiển thị `resolution.status` (`DESCRIPTION_ONLY`), provider (`user_input`), **warning message**;
  - hiển thị nguyên văn description người dùng;
  - disclaimer: không có CVE record, CWE assignment hay NVD verification; candidates chỉ là
    description similarity.
- Record CVE thật vẫn dùng “CVE information”; không tạo CVE ID giả.

### Test
`test_description_only_is_marked_unverified_and_not_invalid_cve` — HTML có
`USER-PROVIDED DESCRIPTION`, `UNVERIFIED DESCRIPTION`, `DESCRIPTION_ONLY`, `user_input`,
warning message, không có “CVE information”, không có `INVALID_CVE`; API `input_mode=description_only`,
`record_kind=description_only`, resolution `DESCRIPTION_ONLY/user_input`.

**Kết quả: FIXED.**

---

## GUI-03 — Nút ví dụ là sample CVE giả; fake record không có badge riêng

### Root cause
`examples = sorted(dataset.splits["train"])[:8]` lấy 3 CVE demo fixture giả; template không có badge
phân biệt fake/real/benchmark.

### Patch
`gui/app.py`:

- `BENCHMARK_CVE_EXAMPLES = (CVE-2021-44228, CVE-2017-5638, CVE-2014-6271, CVE-2022-22965)`.
- `_load_benchmark_examples()` đọc **read-only** `evaluation/datasets/retrieval_benchmark.json`,
  chỉ trả CVE thật có trong `cases`; fallback là CVE id `CVE-*` trong benchmark. Không sinh ID giả.
- `index()`/`analyze_form()` truyền `examples` này; không dùng splits fake.

`gui/templates/index.html`:

- Nút ví dụ ghi “Real local benchmark CVE examples (snapshot records, not live NVD verification)”.
- Badge theo `record_kind`:
  - `sample_fake` → `SAMPLE / FAKE DATA — not a real CVE record` + warning “Do not present it as a
    real vulnerability.”
  - `local_benchmark` → `LOCAL BENCHMARK RECORD — snapshot, not live NVD verification`
  - `nvd_live` → `NVD API RECORD — live verification`
  - `description_only` → `UNVERIFIED DESCRIPTION — no CVE record`
- 3 fake fixture vẫn resolve được (không xóa dữ liệu), nhưng được dán nhãn rõ.

### Test
- `test_form_examples_are_real_benchmark_cves_not_fake_samples` — trang chủ có 4 CVE thật, **không**
  có `CVE-2024-0001`.
- `test_fake_and_benchmark_records_have_distinct_provenance_badges` — fake có badge SAMPLE/FAKE +
  warning; benchmark có badge LOCAL BENCHMARK, không có SAMPLE/NVD live.
- Test cũ `test_gui_keeps_all_fake_sample_cves_available` vẫn pass (3 fake vẫn 200).

**Kết quả: FIXED.**

---

## GUI-05 — Thiếu loading/timeout; mất input; nhãn score chung chung

### Root cause
Form POST full-page, không JS/loading/timeout; `analyze_form()` không truyền lại input; score ghi
“score” không nói similarity/không phải xác suất.

### Patch
`gui/static/app.js` (mới, progressive enhancement, defer):

- Chặn submit trùng (`pending` guard + disable button + `aria-busy`).
- Hiển thị “Analyzing…” trong `#request-status` (`role="status" aria-live="polite"`).
- `AbortController` timeout mặc định **120000 ms**, đọc `data-timeout-ms` trên form; timeout hiển thị
  hướng dẫn chờ/retry/restart without checkpoint; lỗi mạng hiển thị “Your input is kept; retry…”.
- Fetch same-origin `form.action` + `FormData`; thay `#main-content` bằng kết quả server, giữ input
  trong DOM khi lỗi; nút ví dụ dùng `data-fill-*` + focus.
- Không dùng `innerHTML`; chỉ `textContent`, DOMParser + `replaceWith`.

`gui/app.py` `index()`/`analyze_form()` truyền `input_cve_id`/`input_description` (giá trị gốc, không
uppercase) để server-side render giữ input kể cả khi JS tắt.

`gui/templates/index.html`: form có `data-timeout-ms="120000"`, status region, hint rõ; score
phrasing đổi thành **similarity score** kèm “(not a probability or confidence; not calibrated)” ở
header/selected prediction; candidate score ghi “not a probability”. Không đặt threshold mới; giá
trị threshold vẫn lấy từ backend.

### Test
- `test_no_result_sections_rendered_for_errors` — input `CVE-2099-12345`/description và `abc` được
  giữ trong `value`/textarea sau lỗi.
- `test_static_loading_timeout_and_accessibility_contract` — template có `data-timeout-ms="120000"`,
  `role=status/alert`, script defer; `app.js` có AbortController/FormData/fetch/pending/timeout/
  aria-busy; CSS có focus-visible.
- `test_fake_and_benchmark_records_have_distinct_provenance_badges` — HTML có “not a probability or
  confidence”.
- Không chạy JS trong browser thật; chỉ static + Flask client.

**Kết quả: FIXED** (source + static/client test). Hạn chế: loading/timeout phía client chưa được
diễn tập trong browser thật (không có browser automation trong D.1).

---

## GUI-06 — Docs/footer nói “no exploit source code” nhưng template render snippet; docs lỗi thời

### Root cause
Template cũ render `<pre><code>{{ code.snippet }}</code></pre>`; footer/README/docs lại khẳng định
không có source; `docs/gui-report-vi.md` mô tả dataset paper 114.560 CVE, predictions 69.791,
technique_mappings 665, branch `feature/paper-reproduction` — không đúng runtime.

### Policy được chọn
**Không render raw PoC source code trong HTML.** Giữ dữ liệu gốc trong API/evidence để kiểm toán,
không xóa artifact, không thực thi.

### Patch
- `gui/templates/index.html` macro `render_flow`: khi có `step.exploit_code`, chỉ render card metadata
  (ExploitDB ID, technique, source URL link) + câu “PoC reference metadata only — raw snippet withheld
  by GUI policy; KHÔNG được thực thi trong lab này” + “Raw PoC source code is not rendered in this web
  UI.” **Không còn `code.snippet`, không còn `<pre>`**.
- `gui/app.py` `_flow_view`/`_generated_flow_view` vẫn giữ `snippet` trong `reference_flow` /
  `generated_flow` (API/evidence) và `exploit_code_evidence`/`evidence_bundle`; dữ liệu gốc không bị
  xóa, không bị đưa vào HTML.
- Docstring `gui/app.py`, footer template, README (GUI + ExploitDB sections), `docs/gui-report-vi.md`
  cập nhật đúng: GUI không hiển thị raw snippet, không thực thi exploit; T5 reference-only mặc định.
- `docs/gui-report-vi.md` viết lại theo runtime:
  - clean checkout: 3 CVE demo fixture giả + 615 CAPEC + 9 CVE thật trong retrieval benchmark;
  - `predictions=0`, `technique_mappings=0`;
  - full 114.560-CVE dataset là **external/unbundled**, không đi kèm clean checkout;
  - reference/demo mode mặc định; explicit checkpoint mới bật generation;
  - score là similarity/ranking, không phải probability/confidence;
  - giới hạn: chưa browser/screen-reader/T5 thật.

### Test
- Cập nhật `test_gui_displays_reference_poc_warning_and_omits_empty_code`:
  - API vẫn có `reference_flow[...].exploit_code[0].snippet == "print('reference')"` và
    `evidence_bundle` giữ snippet/hash/source (audit);
  - HTML có “PoC reference metadata only”, “EDB-1”, source URL, **không** có `print('reference')`
    hay `print(&#39;reference&#39;)`, không có “unrelated secret text”.
- `test_raw_poc_snippet_is_not_rendered_in_template` — template không có `code.snippet`, `<pre>`,
  có câu withheld.
- `test_gui_doc_matches_current_checkout_runtime` — doc có External/unbundled, 3 fake, 9 real,
  reference/demo mode, không có `69.791`, có `predictions=0`, ghi chú lịch sử branch cũ, giới hạn
  browser.

**Kết quả: FIXED** (source + test). Hạn chế: chưa browser rehearsal; API nội bộ vẫn có thể mang
snippet từ artifact để kiểm toán provenance (không render HTML, không thực thi).
