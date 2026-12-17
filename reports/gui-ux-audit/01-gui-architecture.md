# 01 — GUI Architecture Audit

## 1. Entry points

| Thành phần | Vị trí | Vai trò |
|---|---|---|
| GUI entry point | `gui/app.py` (`main()` dòng 629–643) | Chạy Flask local, bind `127.0.0.1` (mặc định port 5000), `debug=False` |
| App factory | `gui/app.py::create_app()` (dòng 216–626) | Nạp dataset + các mapper/resolver + generator (nếu có) rồi đăng ký routes |
| Template | `gui/templates/index.html` | Trang duy nhất, render server-side bằng Jinja2 (autoescape mặc định bật) |
| CSS | `gui/static/style.css` | 60 dòng, không có file JS riêng |
| Backend API (optional, tách biệt) | `api/main.py::create_app()` | FastAPI app độc lập; **GUI không gọi FastAPI** |

Không có frontend JavaScript gọi backend API. Tương tác duy nhất phía client là các nút ví dụ dùng `onclick` inline để điền ô `cve_id` (`index.html:62`). Form submit là POST form HTML thuần (full page reload); không có `fetch`/XHR, không có loading state, không có timeout phía client.

## 2. Flask routes của GUI

| Method | Route | Handler | Input | Output | Ghi chú |
|---|---|---|---|---|---|
| GET | `/` | `index()` (`app.py:581-584`) | — | HTML `index.html` (`result=None`) | `examples = sorted(splits["train"])[:8]` → hiện tại là 2 sample giả `CVE-2024-0001`, `CVE-2024-0002` |
| POST | `/analyze` | `analyze_form()` (`app.py:586-597`) | Form `cve_id`, `description` | HTML `index.html` (luôn HTTP 200 kể cả khi lỗi) | Gọi `analyze()` đồng bộ; lỗi hiển thị trong panel `.panel.error` |
| GET | `/api/analyze` | `analyze_api()` (`app.py:599-611`) | Query `cve_id`, `description` | JSON + HTTP status map | `INVALID_CVE_ID`→422, `NOT_IN_LOCAL_DATASET`/`CVE_NOT_FOUND`→404, `SOURCE_UNAVAILABLE`→503, `INSUFFICIENT_DESCRIPTION`→422, còn lại 400 nếu có error |
| GET | `/health` | `health()` (`app.py:613-624`) | — | JSON: `status`, `dataset`, `cves`, `capecs`, `predictions`, `technique_mappings` | Không báo trạng thái ExploitDB/generator/availability artifact |

### Luồng xử lý chính (`analyze()`, `app.py:305-579`)

1. **CVE resolution:** nếu có `cve_id` → `CveResolver.resolve(cve_id)` (`src/vuln2action/connectors/cve_resolution.py`).
   - Thứ tự nguồn: reproduction records (`data/processed/reproduction/cves.jsonl`) → retrieval benchmark (`evaluation/datasets/retrieval_benchmark.json`) → NVD API 2.0 **chỉ khi** env `V2A_ENABLE_NVD_LOOKUP` bật (mặc định tắt).
   - Nếu resolve lỗi/không có record → trả `{error, error_code, resolution}` và dừng (không có block ExploitDB).
   - Nếu có record CVE → ghi đè `description` bằng mô tả của record.
2. **Description-only:** không có `cve_id` → bỏ qua resolver; `description` là input người dùng (unverified); `resolution` giả lập `DESCRIPTION_ONLY`/`provider=user_input`.
3. **CWE → CAPEC candidate set:**
   - Nếu có CVE: `cve.cwe` ∩ `capec.related_cwe_ids` trong catalog + `cve_capec_candidates.jsonl` (edge từ file candidate, gắn nhãn source).
   - Không có CVE: toàn bộ 615 CAPEC.
4. **Ranking CAPEC:** `TfidfCapecSelector(dataset.capecs).scores(description, candidate_ids)` (fallback lexical). Lấy candidate điểm dương cao nhất làm `selected_id`.
   - Nếu có file precomputed predictions (`capec_selection/capec_predictions_word2vec_all.jsonl`) và `selected_capec_id` nằm trong candidate set → ghi đè bằng prediction đó (`method="precomputed Word2Vec"`). **File này không có trong checkout hiện tại → nhánh này không hoạt động ở runtime hiện tại.**
5. **Reference flow:** `_flow_view(capec, technique_map)` tạo 3 phase Explore/Experiment/Exploit từ `execution_flow` CAPEC; gắn `exploit_id`/mô tả/score nếu technique có trong `technique_exploit_map.jsonl`. **File technique map không có trong checkout hiện tại → không có exploit_id/snippet.**
6. **Generation status:**
   - Mặc định `provider=unavailable`, `status=unavailable` khi không có generator.
   - Nếu `generator` không None (được inject, hoặc `T5Generator` được khởi tạo): gọi `generator.generate_flow(...)` **đồng bộ trong request**; `T5Generator._ensure_loaded()` lazy-loads model ở lần gọi đầu tiên. Lỗi bất kỳ → `status="failed"`.
   - `T5Generator` được tạo trong `create_app` nếu `checkpoint_path`/`V2A_GUI_CHECKPOINT` hoặc **checkpoint mặc định** `data/external/stage1_ttalgies/t5_stage1_paper_target_fp32/checkpoint-3465` tồn tại và có `model.safetensors` (`app.py:281-292`).
7. **ExploitDB view:** `build_exploitdb_view()` (`src/vuln2action/exploitdb/aggregate.py`) chạy 2 nhánh độc lập:
   - Direct: `DirectCveMapper.from_jsonl(data/external/exploitdb/metadata.jsonl)` — exact CVE trong field `codes`; manifest hash check (`manifest.json`).
   - Semantic: `load_semantic_index(data/processed/exploitdb_mapping/technique_edb_word2vec.jsonl)` — precomputed lookup, đọc `mapping_manifest.json`, kiểm SHA-256 output; **không chạy model inference mỗi request**.
8. **Render:** `response` dict ~20 khóa (cve_id, description, resolution, cve_information, weakness_mapping, capec_mapping, method, selected_*, score, flow, reference_flow, generated_flow, generation_status, candidates, has_technique_mapping, exploitdb, ...). Template `index.html` render các section tương ứng.

## 3. Backend API (FastAPI — tách biệt, không được GUI dùng)

| Method | Route | Handler | Ghi chú |
|---|---|---|---|
| GET | `/cve/resolve/{cve_id}` | `api/routes/cve.py` | Trả resolution từ `request.app.state.cve_resolver` |
| GET | `/cve` | `api/routes/cve.py` | Liệt kê sample CVEs (`load_sample_cves()`) |
| GET | `/cve/{cve_id}` | `api/routes/cve.py` | Đọc sample CVE |
| GET | `/analysis/resolve/{cve_id}` | `api/routes/analysis.py` | Resolve CVE → `analyze_cve()` → trả `resolution`, `cwe_mapping`, `capec_mapping`, `workflow`, `exploitdb`, `contexts`. Nếu CVE record không có `lab_id` → `workflow.kind="GENERATION_UNAVAILABLE"`. |
| POST | `/analysis` | `api/routes/analysis.py` | `AnalysisResponse` từ `analyze_cve()` |
| POST | `/reproduction` | `api/routes/reproduction.py` | Chỉ simulation; raise nếu `settings.pipeline.simulate_execution` tắt |
| GET | `/results/{run_id}` | `api/routes/results.py` | Đọc report JSON local, validate run_id + path containment |

`api/main.py` đọc `data/processed/reproduction/cves.jsonl` nếu có (nếu không thì fallback `data/samples/sample_cves.json`), nạp ExploitDB direct/semantic mapper và CAPEC techniques map. GUI Flask **không** import FastAPI app và không gọi các route này.

## 4. Sơ đồ luồng (Flask GUI)

```text
Browser (127.0.0.1:5000)
  │  GET /  |  POST /analyze (form)  |  GET /api/analyze (JSON)  |  GET /health
  ▼
Flask GUI (gui/app.py)
  ├─ CveResolver.resolve(cve_id)
  │    ├─ data/processed/reproduction/cves.jsonl            (3 sample giả)
  │    ├─ evaluation/datasets/retrieval_benchmark.json      (9 CVE thật, NVD 2026-10-27)
  │    └─ NVD API 2.0 (chỉ khi V2A_ENABLE_NVD_LOOKUP bật; mặc định tắt)
  ├─ TfidfCapecSelector (in-memory TF-IDF trên CAPEC name+description)
  │    ├─ CAPEC catalog: data/processed/reproduction/capec.json (615)
  │    └─ candidates: CWE related_cwe_ids + cve_capec_candidates.jsonl
  │    └─ [optional, thiếu] capec_predictions_word2vec_all.jsonl
  ├─ _flow_view(capec, technique_map)
  │    └─ [optional, thiếu] flow_dataset_stage2/technique_exploit_map.jsonl
  ├─ Optional T5Generator (tự phát hiện checkpoint mặc định nếu tồn tại; lazy-load)
  └─ build_exploitdb_view()
       ├─ DirectCveMapper ← data/external/exploitdb/metadata.jsonl (+ manifest.json)
       └─ semantic index ← data/processed/exploitdb_mapping/technique_edb_word2vec.jsonl (+ mapping_manifest.json)
  ▼
Jinja2 index.html (server-side render) → HTML về Browser
```

## 5. Error handling

- `create_app()`: nếu dataset thiếu (`load_selection_dataset` raise `FileNotFoundError`) → raise `RuntimeError` kèm hướng dẫn; không auto-download.
- Mapper/artifacts ExploitDB thiếu → không raise; trả `METADATA_UNAVAILABLE` / `MODEL_UNAVAILABLE` (xem `aggregate.py`, `direct.py`).
- Hash mismatch/corrupt artifact → `DirectCveMapper.from_jsonl` trả mapper có `data_error` → `DATA_ERROR`; semantic loader trả `(None, {}, "DATA_ERROR")`.
- T5 generation exception → bắt `except Exception` (không log chi tiết) → `generation_status.status="failed"` với reason chung.
- `/analyze` luôn HTTP 200 cho lỗi nghiệp vụ và hiển thị block lỗi; `/api/analyze` map error_code → HTTP status.
- Không có global error handler tùy chỉnh cho exception ngoài dự kiến trong route (ví dụ lỗi template/serialization) → Flask trả trang lỗi mặc định.
- NVD timeout/network error → `SOURCE_UNAVAILABLE` (503) với message `NVD lookup failed: ...` (chỉ khi NVD được bật).

## 6. Frontend assets & bảo mật cơ bản

- `index.html` dùng Jinja2 autoescape; không có filter `|safe`, không render HTML thô từ dữ liệu. PoC snippet (nếu có) được escape (test `test_gui.py:352-354` xác nhận `&#39;`).
- Không có CSRF token trên form POST (localhost-only, read-only, tác động thấp); không có authentication.
- Bind `127.0.0.1` cố định trong `main()` (`host="127.0.0.1"`); không có option mở public.
- Không có CSS cho `.exploit-code` dù template dùng class này (`index.html:33`).
- Không có JS → không có loading state, timeout, progressive enhancement, hay validation phía client.
