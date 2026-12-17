# 02 — Feature Inventory (GUI/UX)

Phương pháp: đọc source + chạy Flask test client in-process (`PYTHONDONTWRITEBYTECODE=1`, `checkpoint_path` trỏ đường dẫn thiếu để tắt T5) trên dữ liệu local hiện có, cùng `GET /` và `GET /health` trên server sống. Không chạy T5 inference, không chạy `pytest`.

Ký hiệu:
- **WORKING**: đã xác minh runtime bằng request in-process / GET server sống.
- **CODE_ONLY**: chỉ xác minh bằng đọc source/unit test hiện có, không kích hoạt runtime (tránh tạo/sửa artifact).
- **UNAVAILABLE_IN_CHECKOUT**: code có nhưng artifact/dữ liệu không có trong checkout hiện tại.
- **UNVERIFIED**: chưa chạy do ràng buộc không thực hiện inference nặng.
- **NOT_APPLICABLE**: không tồn tại khái niệm trong dữ liệu/GUI hiện tại.
- **OUT_OF_SCOPE_STATIC**: chỉ kiểm kê tĩnh, không chạy FastAPI.

| ID | Chức năng | Kết quả | Bằng chứng chính | Finding |
|---|---|---|---|---|
| F-01 | Nhập CVE thật có trong local (CVE-2021-44228, CVE-2014-6271, CVE-2017-5638, CVE-2022-22965) | WORKING | `/api/analyze` HTTP 200; `resolution.status=RESOLVED_LOCAL`, `provider=local_retrieval_benchmark` | — |
| F-02 | Nhập sample CVE giả (CVE-2024-0001/0002/0003) | WORKING (nhưng UX rủi ro) | `provider=local_reproduction_dataset`; description `SAMPLE (fake): ...`; button ví dụ trên `/` chỉ là 2 sample này | GUI-03 |
| F-03 | Nhập CVE sai định dạng (`not-a-cve`) | WORKING | `/api/analyze` HTTP 422, `error_code=INVALID_CVE_ID`, HTML hiện `INVALID_CVE_ID: Enter a CVE ID in the form CVE-YYYY-NNNN...` | — |
| F-04 | Nhập CVE unknown (`CVE-2099-12345`) | WORKING (NVD disabled) | `/api/analyze` HTTP 404, `NOT_IN_LOCAL_DATASET`; message nêu rõ NVD lookup disabled. Nhánh NVD timeout/503 chỉ có trong unit test `test_gui_external_source_failure_is_distinct_from_not_local` (CODE_ONLY) | — |
| F-05 | Chỉ nhập mô tả (description-only) | WORKING (nhưng hiển thị gây nhầm) | HTTP 200; `resolution.status=DESCRIPTION_ONLY`, `provider=user_input`, `cve_id=(description input)`, `capec_mapping.kind=description_similarity_prediction`, chọn CAPEC-253; message "unverified user input" không render ra HTML | GUI-02, GUI-09 |
| F-06 | Input rỗng | WORKING | `/api/analyze` HTTP 422 `INSUFFICIENT_DESCRIPTION`; HTML panel lỗi `Provide a CVE ID or a vulnerability description.` | — |
| F-07 | CWE mapping có dữ liệu | WORKING | `weakness_mapping.status=AVAILABLE`; `method=source-assigned CWE`; hiển thị CWE list (CVE-2021-44228: CWE-20/400/502/917) + source NVD | — |
| F-08 | CWE mapping không có dữ liệu | CODE_ONLY | `app.py:511-516` trả `status=MAPPING_UNAVAILABLE`, `source=""`; không có record local nào thiếu CWE để chạy thực tế | — |
| F-09 | CAPEC mapping indirect (TF-IDF trên CWE→CAPEC candidates) | WORKING | CVE-2021-44228→CAPEC-136 (0.0746), CVE-2014-6271→CAPEC-88 (0.0453), CVE-2022-22965→CAPEC-35 (0.0567), CVE-2024-0001→CAPEC-591 (0.2309); `kind=indirect_cwe_to_capec_prediction`, `method="TF-IDF over CWE→CAPEC candidates"`, message nêu rõ là prediction không phải ground truth | GUI-05 (score label) |
| F-10 | CAPEC prediction precomputed Word2Vec | UNAVAILABLE_IN_CHECKOUT | File `data/processed/reproduction/capec_selection/capec_predictions_word2vec_all.jsonl` không tồn tại; `/health` → `predictions: 0` | GUI-11 |
| F-11 | CAPEC mapping unavailable / không có candidate | WORKING | CVE-2017-5638 (CWE-755 không có edge trong CAPEC catalog) → `capec_mapping.status=MAPPING_UNAVAILABLE`, `selected_capec_id=None`, HTML "CAPEC mapping unavailable" | GUI-10 |
| F-12 | CAPEC mapping từ mô tả (không CVE) | WORKING | Description-only → description_similarity_prediction trên toàn bộ CAPEC; không gắn CWE evidence | GUI-02 |
| F-13 | CAPEC Deprecated/Obsolete | NOT_APPLICABLE | `capec.json` chỉ có key `abstraction, capec_id, description, execution_flow, name, parent_ids, related_cwe_ids`; không có status/deprecated/obsolete; template không hiển thị | — |
| F-14 | ExploitDB direct match | WORKING | CVE-2021-44228: `MATCHED`, 3 matches; CVE-2014-6271: `MATCHED`, 23 matches; CVE-2017-5638: `MATCHED`, 2 matches; `is_verified_exploit=false`, evidence `{field: codes, match_type: exact}` | — |
| F-15 | ExploitDB direct no match | WORKING (label sai) | CVE-2022-22965 & CVE-2024-0001: `status=NO_MATCH`, `match_count=0`; HTML vẫn hiện "Label: DIRECT CVE MATCH" cạnh "NO DIRECT EDB MATCH" | GUI-01 |
| F-16 | ExploitDB direct metadata unavailable | WORKING (label sai) | `create_app(exploitdb_metadata_path=missing)` → `METADATA_UNAVAILABLE`; HTML hiện "Direct mapping unavailable ? METADATA_UNAVAILABLE: ExploitDB metadata is not ingested." nhưng vẫn "Label: DIRECT CVE MATCH" | GUI-01 |
| F-17 | ExploitDB direct DATA_ERROR (corrupt/hash mismatch) | CODE_ONLY | `direct.py:80-113`, `121-124` trả `DATA_ERROR`; chưa kích hoạt (không tạo artifact lỗi) | GUI-12 |
| F-18 | ExploitDB semantic candidates (precomputed Word2Vec) | WORKING | CVE-2021-44228: `AVAILABLE`, 18 candidates; CVE-2014-6271: `AVAILABLE`, 24; `execution_mode=PRECOMPUTED_LOOKUP`, `model_inference_per_request=false(no)`, `model_hash=UNAVAILABLE_MODEL_WEIGHTS_NOT_RETAINED`, `training_corpus_status=LEGACY_TRANSDUCTIVE_TECHNIQUES_INCLUDED` | — |
| F-19 | ExploitDB semantic không có technique/CAPEC | WORKING | CVE-2017-5638, CVE-2022-22965: `CAPEC_UNAVAILABLE`, 0 candidates; HTML "Semantic mapping unavailable ? CAPEC_UNAVAILABLE..." | GUI-10 |
| F-20 | ExploitDB semantic model unavailable | WORKING | `create_app(exploitdb_semantic_path=missing)` → `MODEL_UNAVAILABLE`; HTML "Semantic mapping unavailable ? MODEL_UNAVAILABLE: No valid precomputed Word2Vec mapping is available." (vẫn label "WORD2VEC SEMANTIC CANDIDATE") | GUI-01 |
| F-21 | ExploitDB semantic DATA_ERROR | CODE_ONLY | `aggregate.py:30-41, 96-97` trả `DATA_ERROR` khi manifest thiếu/hash sai/JSON lỗi; message generic | GUI-12 |
| F-22 | Hiển thị PoC snippet tham khảo (exploit_code) | UNAVAILABLE_IN_CHECKOUT | `technique_exploit_map.jsonl` không tồn tại; `/health` → `technique_mappings: 0`; template `index.html:32-39` và test `test_gui_displays_reference_poc_warning_and_omits_empty_code` cho thấy khi artifact có thì snippet được render | GUI-06 |
| F-23 | Generation unavailable (không có checkpoint/generator) | WORKING | Với `checkpoint_path` thiếu: `generation_status.status=unavailable`, `provider=unavailable`; HTML "Generation status: unavailable (unavailable)" + message "T5 checkpoint and generated-flow wiring are not available..." | — |
| F-24 | Generation T5 success (flow do model sinh) | UNVERIFIED | Checkpoint mặc định tồn tại + `torch`/`transformers` đã cài; `create_app` sẽ tạo `T5Generator` và lazy-load khi gọi lần đầu; không chạy inference vì nặng/không được phép; unit test dùng `_FakeGenerator` | GUI-04, GUI-05 |
| F-25 | Generation failed (exception / rỗng) | CODE_ONLY | `app.py:438-473` bắt exception → `status=failed` reason chung; nhánh rỗng `steps` → failed; chưa kích hoạt runtime | — |
| F-26 | Reference execution flow (CAPEC catalog) | WORKING | CVE-2021-44228 & CVE-2014-6271 hiển thị flow 3 phase; CVE-2017-5638 không có CAPEC → "No CAPEC reference flow is available..." | GUI-07, GUI-10 |
| F-27 | API JSON `/api/analyze` + `/health` | WORKING | HTTP status codes & JSON keys như mô tả kiến trúc; `/health` trả counts hiện tại | — |
| F-28 | FastAPI routes (`/cve`, `/analysis`, `/reproduction`, `/results`) | OUT_OF_SCOPE_STATIC | Chỉ kiểm kê source; GUI không gọi; chưa khởi động FastAPI server | — |
| F-29 | Error/empty state HTML | WORKING | Error panel hiển thị `error_code` + message cho INVALID/NOT_IN_LOCAL/INSUFFICIENT; form không giữ lại giá trị đã nhập | GUI-05, GUI-13 |

## Tổng hợp

- Tổng hạng mục kiểm tra: **29**
- WORKING (xác minh runtime): **20** (F-01…F-07, F-09, F-11, F-12, F-14…F-16, F-18…F-20, F-23, F-26, F-27, F-29)
- CODE_ONLY: **4** (F-08, F-17, F-21, F-25)
- UNAVAILABLE_IN_CHECKOUT: **2** (F-10, F-22)
- UNVERIFIED: **1** (F-24)
- NOT_APPLICABLE: **1** (F-13)
- OUT_OF_SCOPE_STATIC: **1** (F-28)

## Ghi chú dữ liệu local

- Dataset GUI mặc định `data/processed/reproduction` là **demo fixture** (3 CVE giả) đúng như `DEMO_FIXTURE.md` mô tả; ngoài ra GUI resolve thêm 9 CVE thật từ `evaluation/datasets/retrieval_benchmark.json` (NVD 2.0, snapshot 2026-10-27).
- Không có CVE nào trong reproduction dataset là CVE thật; các CVE thật duy nhất hiển thị được là 9 case của retrieval benchmark.
- Predictions và technique map đều thiếu ⇒ GUI chạy theo fallback TF-IDF + không có exploit_id/technique mapping.
