# 08 — Test Results (Phase D.1)

## 1. Môi trường chạy

- Windows, PowerShell, Python trong `.venv` của repo; `PYTHONDONTWRITEBYTECODE=1`,
  `PYTHONIOENCODING=utf-8`.
- Không network, không Docker, không T5 checkpoint loading/inference, không child process mạng,
  không exploit/PoC, không heavy benchmark.
- Tất cả test dùng Flask/FastAPI test client + fixture/mock/spy; generator T5 trong test là module
  giả do `monkeypatch.setitem(sys.modules, "vuln2action.generation.t5", …)`.
- NVD lookup tắt mặc định (`V2A_ENABLE_NVD_LOOKUP` không bật trong test app); không gọi NVD API.

## 2. Lệnh chạy

```powershell
$env:PYTHONIOENCODING='utf-8'; $env:PYTHONDONTWRITEBYTECODE='1'
python -m pytest `
  tests/unit/test_gui_remediation.py `
  tests/unit/test_gui.py `
  tests/unit/test_gui_fixture.py `
  tests/unit/test_gui_fresh_clone.py `
  tests/unit/test_exploitdb_gui_integration.py `
  tests/unit/test_exploitdb_api.py `
  tests/unit/test_exploitdb_code.py `
  tests/unit/test_exploitdb_integration.py `
  tests/unit/test_capec_shared_api_contract.py `
  tests/unit/test_capec_closure.py `
  tests/unit/test_capec_data_integrity.py `
  tests/unit/test_capec_legacy_frozen.py `
  tests/unit/test_shared_capec_service.py `
  tests/unit/test_cve_resolution.py `
  tests/unit/test_cve_resolution_api.py `
  -q -p no:cacheprovider --tb=short `
  --junitxml=reports/gui-ux-remediation/evidence/pytest-d1-scope.xml
```

Output đầy đủ: `reports/gui-ux-remediation/evidence/pytest-d1-scope.txt`
JUnit XML: `reports/gui-ux-remediation/evidence/pytest-d1-scope.xml`

## 3. Kết quả tổng

| Metric | Giá trị |
|---|---|
| Passed | **330** |
| Failed | **0** |
| Errors | **0** |
| Skipped | **0** |
| Deselected | **0** |
| Thời gian | 73.17 s |
| Exit code | 0 |

(Đếm lại từ JUnit XML bằng script đọc `testcase`/`failure`/`error`/`skipped`, không chỉ đọc dòng
summary.)

## 4. Phân bố theo file

| File | Số test | Kết quả |
|---|---|---|
| `tests/unit/test_gui_remediation.py` (mới D.1) | 20 | pass |
| `tests/unit/test_gui.py` | 22 | pass |
| `tests/unit/test_gui_fixture.py` | 1 | pass |
| `tests/unit/test_gui_fresh_clone.py` | 1 | pass |
| `tests/unit/test_exploitdb_gui_integration.py` | 6 | pass |
| `tests/unit/test_exploitdb_api.py` | 6 | pass |
| `tests/unit/test_exploitdb_code.py` | 4 | pass |
| `tests/unit/test_exploitdb_integration.py` | 24 | pass |
| `tests/unit/test_capec_shared_api_contract.py` | 100 | pass |
| `tests/unit/test_capec_closure.py` | 33 | pass |
| `tests/unit/test_capec_data_integrity.py` | 8 | pass |
| `tests/unit/test_capec_legacy_frozen.py` | 84 | pass |
| `tests/unit/test_shared_capec_service.py` | 9 | pass |
| `tests/unit/test_cve_resolution.py` | 7 | pass |
| `tests/unit/test_cve_resolution_api.py` | 5 | pass |
| **Tổng** | **330** | **pass** |

## 5. Test D.1 mới (`tests/unit/test_gui_remediation.py`)

| Test | Finding | Điều chứng minh |
|---|---|---|
| `test_default_mode_never_imports_or_constructs_t5` | GUI-04 | default = reference_only; `T5Generator` không import/construct dù `DEFAULT_T5_CHECKPOINT` tồn tại; API/HTML hiển thị reference-only |
| `test_explicit_checkpoint_enables_spy_generator` | GUI-04 | explicit checkpoint → `enabled_explicit`, construct 1 lần, generated flow hiển thị đúng |
| `test_explicit_env_checkpoint_is_honoured` | GUI-04 | `$V2A_GUI_CHECKPOINT` được dùng đúng |
| `test_missing_explicit_checkpoint_does_not_fall_back_to_default` | GUI-04 | thiếu checkpoint explicit → `unavailable_checkpoint`, không fallback default, HTML nêu lý do |
| `test_enable_generation_false_disables_even_with_checkpoint` | GUI-04 | `enable_generation=False` thắng cả env + path |
| `test_incomplete_explicit_checkpoint_is_unavailable` | GUI-04 | thư mục thiếu `model.safetensors` → unavailable, không construct |
| `test_no_result_sections_rendered_for_errors` | GUI-01/05 | NOT_IN_LOCAL_DATASET / INVALID_CVE_ID / INSUFFICIENT_DESCRIPTION không render result, giữ input |
| `test_direct_and_semantic_badges_are_independent` | GUI-01/10 | direct MATCHED + semantic CAPEC_UNAVAILABLE; không “Label:”; fallback flow đúng |
| `test_no_match_is_not_rendered_as_direct_match` | GUI-01 | NO_MATCH không hiển thị như direct match |
| `test_metadata_unavailable_is_distinct_from_no_match` | GUI-01 | METADATA_UNAVAILABLE tách khỏi NO_MATCH |
| `test_semantic_data_error_message_is_specific` | GUI-12 | DATA_ERROR có message integrity riêng |
| `test_description_only_is_marked_unverified_and_not_invalid_cve` | GUI-02/09/11 | description-only unverified, không INVALID_CVE, direct NOT_APPLICABLE, candidates + method thật |
| `test_fake_and_benchmark_records_have_distinct_provenance_badges` | GUI-03 | SAMPLE/FAKE vs LOCAL BENCHMARK; không NVD live; score không phải probability |
| `test_form_examples_are_real_benchmark_cves_not_fake_samples` | GUI-03 | 4 CVE thật, không CVE-2024-0001 |
| `test_rendered_html_uses_correct_arrows_and_dashes` | GUI-07 | `→`/`—`, template không `" ? "`/`"? {{"` |
| `test_static_loading_timeout_and_accessibility_contract` | GUI-05/08/13 | timeout 120s, AbortController, FormData, role/aria, focus-visible, media query, overflow |
| `test_raw_poc_snippet_is_not_rendered_in_template` | GUI-06 | không `code.snippet`, không `<pre>`, có “raw snippet withheld” |
| `test_gui_doc_matches_current_checkout_runtime` | GUI-06 | doc đúng runtime, không 69.791, có 3 fake/9 thật/external |
| `test_capec_selection_contract_fields_render_without_override` | C.4.1 integration | contract field set, shared_selection, method thật, provenance/limitations |
| `test_source_unavailable_capec_status_is_not_success` | C.4.1 integration | SOURCE_UNAVAILABLE không thành success, không flow giả |

## 6. Thay đổi test cũ (lý do)

| File | Test | Thay đổi | Lý do |
|---|---|---|---|
| `tests/unit/test_gui.py` | `test_gui_displays_reference_poc_warning_and_omits_empty_code` | Không còn assert snippet trong HTML; assert snippet **vẫn có** trong API `reference_flow`/`evidence_bundle`, HTML chỉ có metadata + “raw snippet withheld” | Chính sách GUI-06 mới: raw PoC không render |
| `tests/unit/test_exploitdb_gui_integration.py` | `test_three_target_cves_expose_independent_edb_branches` | Badge semantic chỉ assert khi `expect_semantic=True`; trường hợp False assert status thật (`CAPEC_UNAVAILABLE`) và không có badge candidate | GUI-01: badge phải theo status backend |

Không test cũ nào bị nới lỏng để “cho pass”: hai test trên đang khẳng định hành vi **sai** mà D.0 đã
báo cáo.

## 7. Chất lượng mã

```powershell
python -m ruff check gui/app.py tests/unit/test_gui.py `
  tests/unit/test_gui_remediation.py tests/unit/test_exploitdb_gui_integration.py
# All checks passed!  (exit 0)
git diff --check
# exit 0 (chỉ warning LF→CRLF của Git, không phải whitespace error)
```

`ruff` không lint `gui/static/app.js`/`style.css` (không phải Python); 2 file này được kiểm bằng
static assertions trong `test_static_loading_timeout_and_accessibility_contract` và
`test_raw_poc_snippet_is_not_rendered_in_template`.

## 8. Điều test này KHÔNG chứng minh

- Không chạy browser/Playwright/screen reader: loading indicator, timeout 120s, responsive layout,
  focus order, aria thực tế chưa được diễn tập.
- Không chạy T5 load/inference thật: nhánh generated flow chỉ chứng minh *wiring*, không chứng minh
  chất lượng output T5.
- Không chạy full repository suite; chỉ 15 file liên quan GUI/CAPEC/ExploitDB/CVE resolution.
- Không chạy NVD live, Docker, exploit/PoC, benchmark nặng.

## 9. Chạy lại sau lượt format bên ngoài (14:29–14:31)

Một tiến trình Codex khác đã chạy `ruff format` trên 18 file Python (gồm 3 file test của D.1 — chỉ
đổi định dạng/BOM) và stage chúng; chi tiết ở `09-regression-audit.md` §7. D.1 chạy lại cùng lệnh
trên cây đã format:

- **330 passed / 0 failed / 0 errors / 0 skipped / 0 deselected**, 72.07 s, exit 0.
- Output: `evidence/pytest-d1-scope-postformat.txt`; JUnit: `evidence/pytest-d1-scope-postformat.xml`.
- `python -m ruff check gui/app.py tests/unit/test_gui.py tests/unit/test_gui_remediation.py tests/unit/test_exploitdb_gui_integration.py` → `All checks passed!`
- Đếm lại từ JUnit XML lần 2 xác nhận 330 testcase, 0 failure/error/skipped.
