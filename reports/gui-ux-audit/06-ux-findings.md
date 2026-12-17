# 06 — UX Findings (có evidence)

Mỗi finding gồm: ID, Severity, File/path, Evidence, Steps to reproduce (an toàn, read-only), Expected behavior, Actual behavior, Impact, Recommended fix, Confidence.

Severity: Critical = sai lệch nghiêm trọng bản chất demo/nghiên cứu; High = chức năng chính không hoạt động hoặc hiển thị sai trạng thái; Medium = UX/xử lý lỗi gây khó hiểu; Low = cải thiện giao diện/tài liệu/usability.

Tổng: **Critical 0 · High 2 · Medium 4 · Low 7 = 13 findings.**

---

## GUI-01 — Nhãn "DIRECT CVE MATCH" / "WORD2VEC SEMANTIC CANDIDATE" cố định bất kể status

- **Severity:** High
- **File/path:** `gui/templates/index.html:144-146` (direct label), `gui/templates/index.html:167-169` (semantic label); liên quan `src/vuln2action/exploitdb/direct.py`, `aggregate.py`
- **Evidence:**
  - Template luôn render `<p><strong>Label:</strong> DIRECT CVE MATCH</p>` và `<p><strong>Label:</strong> WORD2VEC SEMANTIC CANDIDATE</p>` trước các dòng Status/Mapping.
  - Runtime (Flask test client, `POST /analyze` `cve_id=CVE-2022-22965`) HTML chứa đồng thời `Label: DIRECT CVE MATCH` và `NO DIRECT EDB MATCH ? No ExploitDB row lists this CVE id.` (JSON `direct_cve_mapping.status="NO_MATCH"`, `match_count=0`).
  - Runtime với `exploitdb_metadata_path` thiếu (`METADATA_UNAVAILABLE`) và `exploitdb_semantic_path` thiếu (`MODEL_UNAVAILABLE`): HTML chứa `Label: DIRECT CVE MATCH` + `Direct mapping unavailable ? METADATA_UNAVAILABLE: ...` và `Label: WORD2VEC SEMANTIC CANDIDATE` + `Semantic mapping unavailable ? MODEL_UNAVAILABLE: ...`.
  - Runtime description-only: `Label: DIRECT CVE MATCH` + `Direct mapping unavailable ? INVALID_CVE: Not a CVE-YYYY-NNNN identifier.`
  - Unit test `tests/unit/test_exploitdb_gui_integration.py:68-69` chỉ assert chuỗi label có mặt, không phân biệt trạng thái.
- **Steps to reproduce:** Chạy Flask test client với `checkpoint_path` trỏ thư mục không tồn tại; `POST /analyze` với `cve_id=CVE-2022-22965` (hoặc `GET /api/analyze?cve_id=CVE-2022-22965`) rồi tìm chuỗi `Label:` và `Status:` trong HTML.
- **Expected behavior:** Nhãn phải phản ánh đúng status: `MATCHED` → "DIRECT CVE MATCH (metadata evidence only)"; `NO_MATCH` → "NO DIRECT CVE MATCH"; `METADATA_UNAVAILABLE`/`MODEL_UNAVAILABLE`/`DATA_ERROR`/`INVALID_CVE` → "UNAVAILABLE"/"DATA ERROR"/"NOT APPLICABLE"; semantic `AVAILABLE` → "WORD2VEC SEMANTIC CANDIDATES", không có candidate → "NO SEMANTIC CANDIDATE", unavailable → "SEMANTIC MAPPING UNAVAILABLE".
- **Actual behavior:** Nhãn match/candidate luôn hiển thị như thể có kết quả, tách rời trạng thái thực.
- **Impact:** Người xem demo có thể kết luận sai rằng ExploitDB có direct match/semantic candidate khi thực tế không match hoặc metadata/model thiếu; vi phạm yêu cầu phân biệt missing data vs no match và không trình bày candidate như direct. Mâu thuẫn trực tiếp ngay trong cùng section.
- **Recommended fix:** Đổi label thành biểu thức điều kiện theo `result.exploitdb.direct_cve_mapping.status` và `result.exploitdb.technique_semantic_mapping.status` (Jinja `{% if %}`), hoặc bỏ hẳn dòng "Label" tĩnh và dùng badge theo status; bổ sung test cho trạng thái NO_MATCH/METADATA_UNAVAILABLE.
- **Confidence:** High (verified runtime + template).

---

## GUI-02 — Description-only hiển thị như "CVE information" và ẩn cảnh báo unverified

- **Severity:** Medium
- **File/path:** `gui/templates/index.html:92-110` (không render `resolution.message`), `gui/app.py:486-498` (tạo `resolution` DESCRIPTION_ONLY với message); `gui/app.py:313-320`
- **Evidence:**
  - `POST /analyze` với `description=Apache Log4j2 JNDI lookup remote code execution`, `cve_id=""` → HTML: `CVE information ID: (description input)`, `Resolution: DESCRIPTION_ONLY`, `Data source: user_input`; không có chuỗi `unverified user input` trong HTML (message chỉ có trong JSON `/api/analyze`).
  - Template không có `{{ result.resolution.message }}` ở bất kỳ đâu.
  - `capec_mapping.kind=description_similarity_prediction`; `weakness_mapping.status=MAPPING_UNAVAILABLE`.
- **Steps to reproduce:** Flask test client, `POST /analyze` với `description="Apache Log4j2 JNDI lookup remote code execution"` (không nhập `cve_id`); tìm `unverified` trong HTML → không thấy.
- **Expected behavior:** Với description-only: không dùng tiêu đề "CVE information" như record CVE; hiển thị cảnh báo rõ "No CVE ID supplied — description is unverified user input"; badge trạng thái `UNVERIFIED DESCRIPTION`; không trình bày ID là `(description input)` dưới nhãn ID của CVE.
- **Actual behavior:** Người xem thấy section "CVE information" với "ID: (description input)", chỉ phân biệt được nếu đọc kỹ `Resolution: DESCRIPTION_ONLY` / `Data source: user_input`.
- **Impact:** Người xem có thể tưởng đây là bản ghi CVE thực/đã xác minh; làm sai bản chất provenance của input.
- **Recommended fix:** Render `resolution.message` trong khối thông báo nổi bật; đổi heading thành "Input / CVE information" (hoặc ẩn section CVE information) khi `resolution.status == "DESCRIPTION_ONLY"`; thêm badge cảnh báo.
- **Confidence:** High (verified runtime).

---

## GUI-03 — Nút ví dụ mặc định là sample CVE giả; fake CVE không có badge riêng

- **Severity:** Medium
- **File/path:** `gui/app.py:583` (`examples = sorted(dataset.splits.get("train", []))[:8]`), `gui/templates/index.html:60-64`; dữ liệu `data/processed/reproduction/cves.jsonl`, `splits.json`
- **Evidence:**
  - `GET /` trên server sống (và test client) render đúng 2 nút ví dụ: `CVE-2024-0001`, `CVE-2024-0002`.
  - `data/processed/reproduction/cves.jsonl` ghi rõ description bắt đầu `SAMPLE (fake): ...`; `DEMO_FIXTURE.md` xác nhận đây là demo fixture giả, không dùng cho nghiên cứu.
  - Các CVE thật local hiện có (9 case trong `evaluation/datasets/retrieval_benchmark.json`: CVE-2014-6271, CVE-2017-5638, CVE-2018-7600, CVE-2019-11043, CVE-2020-0601, CVE-2021-41773, CVE-2021-44228, CVE-2022-22965, CVE-2023-44487) không được gợi ý trên form.
  - Khi phân tích `CVE-2024-0001`, HTML có chữ `SAMPLE (fake)` trong Description + `Data source: local_reproduction_dataset`, nhưng không có badge "SAMPLE/FAKE" ở header/badge `.badge` (badge chỉ hiện `indirect_cwe_to_capec_prediction`); vẫn có CAPEC prediction score 0.2309 và ExploitDB NO_MATCH.
- **Steps to reproduce:** `GET /` (server sống) → quan sát nút ví dụ; `POST /analyze` với `cve_id=CVE-2024-0001` → tìm badge/ID.
- **Expected behavior:** Nút ví dụ trên form chỉ nên là CVE thật có trong local dataset (retrieval benchmark) hoặc nếu giữ sample phải ghi rõ "SAMPLE"; record giả phải có badge cảnh báo rõ ràng cạnh ID; không dùng fake CVE làm ví dụ minh họa "CVE thực".
- **Actual behavior:** Hai nút ví dụ duy nhất là CVE giả; người trình bày bấm nhầm rất dễ; giao diện không phân biệt trực quan fake vs real ngoài chuỗi description.
- **Impact:** Rủi ro demo vi phạm yêu cầu "Không dùng sample CVE giả làm ví dụ về CVE thực"; người xem dễ nhầm fake CVE là real.
- **Recommended fix:** Sinh examples từ danh sách CVE thật của retrieval benchmark (read-only) hoặc bỏ nút ví dụ; thêm badge `SAMPLE (fake)` dựa trên provider `local_reproduction_dataset`/splits; ẩn/không dùng fake record cho demo.
- **Confidence:** High (verified runtime + data).

---

## GUI-04 — Checkpoint T5 mặc định tự động gắn & lazy-load đồng bộ; help text nói ngược lại

- **Severity:** High
- **File/path:** `gui/app.py:281-292` (tự phát hiện `DEFAULT_T5_CHECKPOINT` khi không truyền `--checkpoint`/env), `gui/app.py:407-473` (gọi `generator.generate_flow` đồng bộ trong request), `gui/app.py:629-643` (help text `--checkpoint`: "Without either, the GUI stays read-only/reference-only."), `src/vuln2action/generation/t5.py:282+` (`T5Generator` lazy `_ensure_loaded`), `gui/templates/index.html:56-68` (không loading state)
- **Evidence:**
  - `DEFAULT_T5_CHECKPOINT` trỏ `data/external/stage1_ttalgies/t5_stage1_paper_target_fp32/checkpoint-3465`; đường dẫn này tồn tại trong checkout, có `model.safetensors` 891.644.712 bytes (11 file, ~2,6 GB).
  - `torch` và `transformers` đã cài (`importlib.util.find_spec` → True).
  - Luồng tạo app: `requested = checkpoint_path or env`; nếu rỗng thì `candidate = DEFAULT_T5_CHECKPOINT`; nếu `(candidate/"model.safetensors").is_file()` → import `T5Generator` và gán `generator = T5Generator(checkpoint=candidate)`. Import chỉ bắt `ImportError`; lỗi khởi tạo khác không được bắt.
  - `T5Generator.__init__` chỉ lưu checkpoint; `_ensure_loaded()` xảy ra trong `generate_flow()` → lần `POST /analyze`/`GET /api/analyze` đầu tiên trên server sống sẽ nạp model (~0,9 GB weights) và chạy inference ngay trong request HTTP đồng bộ, không có thông báo loading/timeout.
  - Server đang chạy PID 23212 (`python gui/app.py`, start 18:49:31) working set ~88 MB lúc 19:04 → chưa nạp T5, nhưng vì không truyền `--checkpoint` nên `generator` gần như chắc chắn đã được khởi tạo (import thành công) và sẽ lazy-load ở request analyze đầu tiên. Không gọi `/api/analyze` trên server sống để xác nhận (tránh inference nặng).
  - Help text CLI và `docs/gui-report-vi.md` nói GUI "read-only/reference-only" khi không truyền checkpoint — không còn đúng với code hiện tại.
- **Steps to reproduce (an toàn, không bấm analyze trên server sống):** Kiểm tra sự tồn tại của `checkpoint-3465/model.safetensors`; đọc `gui/app.py:281-292`; chạy `python gui/app.py --help` để xem help text; (không nên) gọi `/api/analyze?cve_id=CVE-2021-44228` trên server đang chạy sẽ kích hoạt lazy-load.
- **Expected behavior:** Hành vi mặc định phải khớp tài liệu/help; nếu muốn tự dùng checkpoint thì help phải nói rõ và UI phải có loading/progress/timeout; hoặc mặc định tắt T5 (chỉ bật bằng cờ/env) để demo ổn định.
- **Actual behavior:** T5 tự động được wiring mặc định; request đầu tiên có thể treo lâu/khó đoán, không có phản hồi UI; tài liệu nói không kết nối T5.
- **Impact:** Rủi ro cao khi demo: người trình bày gõ CVE, trang đứng nhiều chục giây (hoặc hơn) khi nạp model; dễ bị hiểu là lỗi; có thể timeout trình duyệt/proxy; tài liệu gây hiểu nhầm rằng không có T5 wiring.
- **Recommended fix:** Trước demo: chạy `python gui/app.py --checkpoint <duong_dan_khong_ton_tai>` (hoặc thêm cờ `--no-generator`) để tắt T5. Về lâu dài: thống nhất mặc định (tắt generator trừ khi `--checkpoint`/env hoặc `--enable-t5`), sửa help text + `docs/gui-report-vi.md`; thêm timeout + loading state (xem GUI-05); bắt rộng exception khi khởi tạo generator và báo trạng thái thay vì làm hỏng `create_app`.
- **Confidence:** High cho sự kiện code/disk/lazy-load; chưa đo latency thực tế (cố ý không chạy T5 inference).

---

## GUI-05 — Thiếu loading/timeout state; form không giữ lại input; score ghi chung "score"

- **Severity:** Medium
- **File/path:** `gui/templates/index.html:56-68` (form HTML thuần, không JS), `index.html:83, 130` (`score` label), `gui/app.py:586-597` (POST render không truyền lại input), `gui/app.py:438-473` (không timeout cho T5)
- **Evidence:**
  - Không có JS/file static nào ngoài `style.css`; submit form là full-page POST, không có trạng thái "Analyzing..."/spinner/disable button.
  - `analyze_form()` render `index.html` chỉ với `result`, `error`, `examples` — không truyền `cve_id`/`description` đã nhập; ô input/textarea trong template không có `value`/nội dung → sau mỗi lần submit bị xóa.
  - Không có timeout cho `generator.generate_flow`; exception bị bắt chung chung.
  - Header CAPEC hiển thị `{{ result.method }} — score {{ "%.4f" }}`, dòng Selected prediction `(score)` — không ghi rõ "similarity score" và không nói không phải xác suất (message dưới CAPEC section có nói prediction nhưng score thấp 0.045–0.075 dễ bị hiểu là xác suất rất thấp/điểm tin cậy).
- **Steps to reproduce:** `POST /analyze` với `cve_id=CVE-2099-12345` rồi xem HTML: panel lỗi không có `value="CVE-2099-12345"` trong input; thử với `CVE-2021-44228` rồi xem nhãn "score".
- **Expected behavior:** Hiển thị trạng thái loading khi xử lý lâu (AJAX hoặc disable submit + banner); timeout cụ thể; giữ lại input sau submit; ghi rõ "TF-IDF/cosine similarity score (not a probability)".
- **Actual behavior:** Không có loading/timeout; input bị xóa; điểm ghi "score".
- **Impact:** Trải nghiệm demo kém, khó chẩn đoán khi chậm; người xem có thể hiểu score là xác suất; presenter phải nhập lại CVE mỗi lần.
- **Recommended fix:** Tối thiểu: truyền lại `cve_id`/`description` vào template và ghi rõ nhãn "similarity score (not a probability)"; nâng cao: chuyển form sang `fetch()` với spinner, `disabled` button, timeout + thông báo.
- **Confidence:** High (verified template/runtime).

---

## GUI-06 — Tài liệu/footer nói "no exploit source code" nhưng template có thể render snippet PoC; docs GUI lỗi thời

- **Severity:** Medium
- **File/path:** `gui/templates/index.html:32-39` (render `exploit_code.snippet`), `index.html:243-245` (footer), `README.md:250-251, 619-649`, `docs/gui-report-vi.md` (mô tả dataset paper 114.560 CVE, predictions 69.791, technique_mappings 665, "chưa gọi checkpoint T5"), `gui/app.py:281-292`
- **Evidence:**
  - Template có khối `<div class="exploit-code">` render `<pre><code>{{ code.snippet }}</code></pre>` kèm link Source khi `step.exploit_code` tồn tại; unit test `tests/unit/test_gui.py:291-355` xác nhận khi `technique_exploit_map.jsonl` có `exploit_code_snippet` thì HTML render snippet (đã escape).
  - Footer ghi "CVE/CWE/CAPEC/ExploitDB metadata and descriptions; no exploit source code."; docstring `gui/app.py:1-5` và README nói GUI chỉ hiển thị descriptions.
  - Trong checkout hiện tại `technique_exploit_map.jsonl` **không tồn tại** (`/health` → `technique_mappings: 0`) nên snippet không được render lúc này; đây là hành vi dormant/conditional.
  - `docs/gui-report-vi.md` vẫn ghi dataset `114.560 CVE`, `predictions=69.791`, `technique_mappings=665`, branch `feature/paper-reproduction`, và "chưa gọi checkpoint T5" — khác hoàn toàn runtime hiện tại (3 fake CVE + 9 benchmark CVE, predictions 0, technique_mappings 0, checkpoint mặc định được tự wiring).
- **Steps to reproduce (không sửa repo):** Đọc `gui/templates/index.html:32-39`; đối chiếu `_flow_view`/`_generated_flow_view` trong `gui/app.py:136-213`; đọc `docs/gui-report-vi.md`; `GET /health` trên server sống (`predictions=0, technique_mappings=0`).
- **Expected behavior:** Mọi tài liệu/footer phải phản ánh đúng khả năng hiển thị snippet (nếu giữ: ghi rõ "có thể hiển thị đoạn mã PoC tham khảo read-only, không thực thi"; nếu bỏ: xóa khối template), và docs GUI cập nhật theo trạng thái hiện tại (dataset demo fixture + retrieval benchmark, không có technique map/predictions).
- **Actual behavior:** Tài liệu và footer khẳng định không có exploit source code trong khi template hỗ trợ render; docs mô tả số liệu cũ không tồn tại trong checkout.
- **Impact:** Sai lệch provenance/tài liệu cho người đọc báo cáo/demo; nếu sau này dataset stage-2 được build, GUI sẽ đột ngột hiển thị PoC snippet trái với mô tả "no exploit source code", gây rủi ro hiểu nhầm rằng GUI có exploit code.
- **Recommended fix:** Quyết định rõ policy: hoặc giữ hiển thị snippet và sửa footer/README/docstring/docs cho đúng (nhấn mạnh read-only, không thực thi, nguồn ExploitDB, hash); hoặc tắt render `exploit_code` trong GUI. Cập nhật `docs/gui-report-vi.md` theo runtime hiện tại.
- **Confidence:** High (source + data + runtime health).

---

## GUI-07 — Ký tự `?` sai thay cho mũi tên/em dash trong template

- **Severity:** Low
- **File/path:** `gui/templates/index.html` dòng 26, 52, 161, 163, 199, 238
- **Evidence:** Raw file (kiểm tra `repr` bằng Python) chứa đúng ký tự ASCII `?`:
  - dòng 26: `<span class="exploit">? {{ technique.exploit_id }}: ...`
  - dòng 52: `<p class="muted">CVE ? CWE ? CAPEC ? execution flow. Local dataset only. No exploit code is executed.</p>`
  - dòng 161: `NO DIRECT EDB MATCH ? {{ ...message }}`
  - dòng 163: `Direct mapping unavailable ? {{ ...status }}...`
  - dòng 199: `Semantic mapping unavailable ? {{ ...status }}...`
  - dòng 238: `Technique ? ExploitDB mapping is not available...`
  - Runtime HTML xác nhận các chuỗi này (ví dụ "CVE ? CWE ? CAPEC ? execution flow", "NO DIRECT EDB MATCH ? No ExploitDB row lists this CVE id", "Technique ? ExploitDB mapping...").
- **Steps to reproduce:** Python đọc `gui/templates/index.html` encoding utf-8; tìm các dòng chứa `?` trong text; hoặc `POST /analyze` với CVE không match.
- **Expected behavior:** Dùng ký tự hiển thị đúng (`→` cho luồng, `—` cho phân cách).
- **Actual behavior:** Hiển thị dấu hỏi gây khó đọc, giống lỗi encoding/dữ liệu.
- **Impact:** Chất lượng trình bày/demo giảm; người xem có thể nghĩ GUI lỗi ký tự.
- **Recommended fix:** Thay 6 vị trí bằng `→`/`—` với UTF-8 (template đã khai báo charset utf-8 và đang dùng `—` ở các dòng khác).
- **Confidence:** High (raw bytes + runtime HTML).

---

## GUI-08 — Thiếu CSS responsive/long-text handling cho kết quả và PoC

- **Severity:** Low
- **File/path:** `gui/static/style.css:1-60` (không có `.exploit-code`, không có `pre` overflow, không `media query`), `gui/templates/index.html:32-38, 46, 48`
- **Evidence:**
  - `.exploit-code` được dùng trong template nhưng không có rule nào trong `style.css`.
  - `<pre><code>{{ code.snippet }}</code></pre>` mặc định `white-space: pre` → dòng dài có thể tràn ngang ra ngoài panel (không có `overflow-x: auto`).
  - `.result-head { display: flex; justify-content: space-between; gap: 16px; align-items: start; }` không `flex-wrap`; `.badge { white-space: nowrap; }` → màn hình hẹp có thể tràn/co hẹp tiêu đề.
  - Không có `@media` query nào; layout chỉ dựa `max-width: 1100px; padding`.
  - Không chạy trình duyệt/Playwright trong audit này → chỉ đánh giá static, chưa đo overflow thực tế.
- **Steps to reproduce:** Đọc `style.css`; (thủ công) thu nhỏ cửa sổ trình duyệt hoặc inject snippet dài để quan sát.
- **Expected behavior:** `.exploit-code pre { overflow-x: auto; max-width: 100%; }`; `.result-head { flex-wrap: wrap; }`; `.badge { white-space: normal; }` hoặc cho phép wrap; thêm media query cho layout hẹp.
- **Actual behavior:** Rủi ro tràn ngang, vỡ layout trên màn hình nhỏ/dòng PoC dài; hiện tại snippet không render nên chưa biểu hiện ở checkout này.
- **Impact:** Giảm khả năng đọc/demo trên laptop/projector độ phân giải thấp.
- **Recommended fix:** Thêm CSS tối thiểu như trên; kiểm tra bằng mắt trên viewport 1280×720 và ~600px.
- **Confidence:** High (static source); responsive behavior chưa tự kiểm chứng bằng browser.

---

## GUI-09 — Description-only hiển thị ExploitDB direct là `INVALID_CVE`

- **Severity:** Low
- **File/path:** `gui/app.py:474-485` (truyền `cve_id=""` vào `build_exploitdb_view`), `src/vuln2action/exploitdb/direct.py:125-127`, `src/vuln2action/exploitdb/aggregate.py:110-112`
- **Evidence:**
  - Với description-only, `analyze()` gọi `build_exploitdb_view(cve_id=cve_id, ...)` với `cve_id == ""`.
  - `DirectCveMapper.map("")` → `normalize_cve_id("") is None` → trả `status=INVALID_CVE`, message "Not a CVE-YYYY-NNNN identifier."
  - HTML hiển thị: `Direct mapping unavailable ? INVALID_CVE: Not a CVE-YYYY-NNNN identifier.`
- **Steps to reproduce:** Flask test client `POST /analyze` với `description` (không `cve_id`); tìm `INVALID_CVE` trong HTML/JSON.
- **Expected behavior:** Khi người dùng chỉ nhập mô tả, direct ExploitDB mapping không áp dụng (`NOT_APPLICABLE`/`NO_CVE_ID`) hoặc ẩn section direct; không báo như lỗi định dạng CVE.
- **Actual behavior:** Báo `INVALID_CVE` dù người dùng chưa từng nhập CVE ID.
- **Impact:** Gây hiểu nhầm rằng input CVE bị sai định dạng; làm nhiễu phần provenance.
- **Recommended fix:** Trong `build_exploitdb_view` thêm trạng thái `NOT_APPLICABLE`/`NO_CVE_ID` khi `cve_id` rỗng (hoặc trong GUI ẩn section direct khi `resolution.status == DESCRIPTION_ONLY`).
- **Confidence:** High (verified runtime).

---

## GUI-10 — Câu fallback generation mâu thuẫn khi không có CAPEC

- **Severity:** Low
- **File/path:** `gui/templates/index.html:223-236`
- **Evidence:**
  - Runtime `POST /analyze` `CVE-2017-5638`: HTML chứa "No generated flow is available. The flow below is a CAPEC reference flow, not T5 output." **và** ngay sau đó "No CAPEC reference flow is available because no CAPEC was selected from supported evidence."
  - Lý do: template luôn render câu "flow below is a CAPEC reference flow" trong nhánh `{% else %}` của `generated_flow`, bất kể `selected_capec_id` có hay không.
  - Ngoài ra `Semantic mapping unavailable ? CAPEC_UNAVAILABLE: No CAPEC technique text was available...` đúng về status nhưng vẫn nằm dưới label "WORD2VEC SEMANTIC CANDIDATE" (GUI-01).
- **Steps to reproduce:** Flask test client `POST /analyze` `cve_id=CVE-2017-5638`; tìm hai câu trên.
- **Expected behavior:** Nếu không có CAPEC: chỉ nói "No generated flow is available and no CAPEC reference flow exists because CAPEC mapping is unavailable."
- **Actual behavior:** Hai câu mâu thuẫn về việc có flow tham chiếu phía dưới hay không.
- **Impact:** Người xem bối rối không rõ có flow hay không.
- **Recommended fix:** Đặt câu "flow below..." trong `{% if result.selected_capec_id %}`.
- **Confidence:** High (verified runtime).

---

## GUI-11 — Nhánh precomputed Word2Vec: metadata ranking candidates không nhất quán; ranking bị ẩn với description-only

- **Severity:** Low (dormant trong checkout hiện tại)
- **File/path:** `gui/app.py:342-367` (chọn prediction Word2Vec đè lên TF-IDF), `gui/app.py:546-550` (`candidate_ranking_method` luôn "TF-IDF similarity over the displayed candidate set" nếu có candidate_ids), `gui/templates/index.html:131-140` (`{% if result.capec_mapping.evidence %}` bọc danh sách candidates)
- **Evidence (source/static):**
  - `ranked_candidates` và `candidate_details` luôn tính bằng `fallback_selector` (TF-IDF). Sau đó nếu có `predicted_id` trong `predictions` và thuộc candidate_ids thì ghi đè `selected_id`, `score`, `method="precomputed Word2Vec"` nhưng **không** đổi `candidate_ranking_method` hay danh sách candidates (vẫn TF-IDF).
  - Với description-only, `cve` là None → `cwe_edges` rỗng → `capec_mapping.evidence=[]`, trong khi `result.candidates` (top 12) vẫn được populate; template ẩn `<details>` vì `evidence` rỗng → không hiển thị candidate ranking dù có candidates.
  - Runtime hiện tại: file predictions không tồn tại nên nhánh Word2Vec chưa xảy ra; description-only runtime xác nhận không thấy danh sách ranked candidates trong HTML.
- **Steps to reproduce:** Kiểm tra source các dòng trên; quan sát HTML description-only không có `<details>` candidates. Muốn kích hoạt nhánh Word2Vec phải có file predictions (không có trong checkout — không tạo).
- **Expected behavior:** Tách rõ `selected_ranking_method` và `candidate_ranking_method`; hiển thị bảng candidates theo đúng phương pháp đã dùng; description-only vẫn hiển thị ranked candidates nếu có `result.candidates`.
- **Actual behavior:** Thông tin phương pháp ranking có thể sai khi có predictions; description-only mất candidate ranking.
- **Impact:** Nếu sau này build lại predictions artifact, người xem có thể hiểu nhầm score Word2Vec là TF-IDF và ngược lại; giảm minh bạch ranking.
- **Recommended fix:** Điều kiện template dùng `{% if result.candidates %}`; thêm field `selected_ranking_method` / sửa `candidate_ranking_method` theo nhánh được dùng; khi prediction Word2Vec được chọn, ghi rõ candidate list là TF-IDF hay Word2Vec.
- **Confidence:** High cho static logic; Medium cho tác động thực tế (dormant).

---

## GUI-12 — Semantic `DATA_ERROR` hiển thị message chung chung giống model unavailable

- **Severity:** Low
- **File/path:** `src/vuln2action/exploitdb/aggregate.py:96-97, 134-144`, `gui/templates/index.html:199`
- **Evidence (source/static):**
  - `load_semantic_index()` trả `(None, {}, DATA_ERROR)` khi manifest thiếu/hash mismatch/JSON lỗi — nuốt mất chi tiết exception.
  - `build_exploitdb_view()` khi `semantic_index is None` trả `status=semantic_status` (ở đây là `DATA_ERROR`) nhưng `message` cố định "No valid precomputed Word2Vec mapping is available."
  - Template hiển thị "Semantic mapping unavailable ? DATA_ERROR: No valid precomputed Word2Vec mapping is available." — có status `DATA_ERROR` nhưng message gợi ý như thiếu model; không phân biệt được artifact hỏng/hash mismatch với artifact chưa build.
- **Steps to reproduce:** Đọc source; muốn quan sát thực tế phải có artifact lỗi (không tạo trong audit).
- **Expected behavior:** Message riêng cho `DATA_ERROR` (ví dụ "Semantic mapping artifact failed integrity/format validation") và giữ status phân biệt với `MODEL_UNAVAILABLE`.
- **Actual behavior:** Message generic; người dùng không biết cần build lại hay kiểm tra hash/manifest.
- **Impact:** Khó chẩn đoán sự cố dữ liệu trong demo; dễ bỏ qua lỗi integrity.
- **Recommended fix:** Trả message riêng theo `semantic_status` trong `build_exploitdb_view`; ghi log chi tiết exception ở loader (không lộ bí mật).
- **Confidence:** High (static), chưa kích hoạt runtime.

---

## GUI-13 — Accessibility cơ bản còn thiếu

- **Severity:** Low
- **File/path:** `gui/templates/index.html:71-75` (error panel), `index.html:55-69` (form), toàn template
- **Evidence (static/runtime):**
  - Panel lỗi `<section class="panel error">` không có `role="alert"`, không `aria-live`; không có heading trong panel lỗi; kết quả thay đổi sau full-page POST không được thông báo cho screen reader.
  - Không có `aria-describedby` liên kết hint với input/textarea; textarea label đã có (`for="description"` — kiểm tra `index.html:65`: `<label for="description">Or paste a vulnerability description</label>` có, input `id="description"` có → OK).
  - Không có skip link / focus style tùy chỉnh (button dùng style mặc định nên vẫn có outline mặc định của trình duyệt).
  - Badge/status chỉ khác nhau bằng chữ; màu badge `.badge` xanh lá cố định cho mọi loại mapping (kể cả MAPPING_UNAVAILABLE) → không phân biệt bằng màu.
- **Steps to reproduce:** Đọc template; kiểm tra bằng trình đọc màn hình/DevTools (không chạy trong audit).
- **Expected behavior:** Error panel có `role="alert"`, heading/region label; hint gắn `aria-describedby`; trạng thái có text rõ (không chỉ màu).
- **Actual behavior:** Thiếu các thuộc tính hỗ trợ accessibility cơ bản.
- **Impact:** Người dùng screen reader khó nhận biết kết quả/lỗi; giảm chất lượng đồ án/demo.
- **Recommended fix:** Thêm `role="alert"` cho error, `aria-live="polite"` cho vùng kết quả, `aria-describedby`, heading trong error panel; có thể thêm class badge theo status.
- **Confidence:** High (static); chưa test bằng screen reader.

---

## Ghi chú finding không đưa vào (thiếu bằng chứng)

- Không tạo finding về "form POST bị CSRF" vì GUI bind localhost read-only, không có side effect ghi dữ liệu — chỉ ghi nhận trong kiến trúc.
- Không tạo finding về "T5 model sinh flow sai/ảo" vì không chạy T5 inference trong audit này (không có bằng chứng runtime).
- Không tạo finding về "Deprecated/Obsolete CAPEC bị hiển thị sai" vì catalog hiện tại không có trường status và GUI không hiển thị khái niệm này.
