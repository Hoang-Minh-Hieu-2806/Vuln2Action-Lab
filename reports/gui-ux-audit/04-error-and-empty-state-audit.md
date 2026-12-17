# 04 — Error & Empty State Audit

Ghi nhận trạng thái thực tế từ test client in-process (checkpoint thiếu → không T5) và GET `/` / `/health` trên server sống. Không chạy request kích hoạt T5.

## 1. Bảng trạng thái UX

| Trạng thái | Có trong GUI? | Bằng chứng | Đánh giá |
|---|---|---|---|
| Loading | **Không** | Form POST HTML thuần (`index.html:56-68`), không JS/CSS spinner; submit làm trình duyệt chờ phản hồi; với T5 lazy-load có thể rất lâu (GUI-04, GUI-05) | Thiếu — Medium/High demo risk |
| Success (CAPEC khả dụng) | Có | HTTP 200; header CAPEC + badge kind; đủ section CVE/CWE/CAPEC/ExploitDB/generation/reference flow | Tốt, nhưng có nhãn lỗi GUI-01/GUI-07 |
| Success (CAPEC không khả dụng) | Có | CVE-2017-5638: "CAPEC mapping unavailable"; vẫn hiển thị CVE info, ExploitDB direct MATCHED 2, câu "No CAPEC reference flow is available..." | Đúng bản chất; mâu thuẫn câu "flow below is a CAPEC reference flow" (GUI-10) |
| Error — định dạng CVE sai | Có | `/api/analyze?cve_id=not-a-cve` → 422 `INVALID_CVE_ID`; POST `/analyze` → 200 + panel `.panel.error`: `INVALID_CVE_ID : Enter a CVE ID in the form CVE-YYYY-NNNN (at least four sequence digits).` | Rõ ràng; form không giữ input (GUI-05) |
| Error — CVE không trong local dataset | Có | `CVE-2099-12345` → 404 `NOT_IN_LOCAL_DATASET` + message nêu rõ không có trong reproduction dataset/retrieval benchmark và NVD lookup đang tắt | Rõ ràng, phân biệt với no-match ExploitDB |
| Error — input rỗng | Có | `/api/analyze` không query → 422 `INSUFFICIENT_DESCRIPTION`; HTML: "Provide a CVE ID or a vulnerability description." | Rõ ràng |
| Error — NVD timeout/network khi bật NVD | Có (code/unit test) | `source_unavailable` → 503 `SOURCE_UNAVAILABLE` message `NVD lookup failed: TimeoutError: test timeout` (unit test `test_gui_external_source_failure_is_distinct_from_not_local`); mặc định NVD tắt | Phân biệt tốt với NOT_IN_LOCAL_DATASET; chưa chạy live |
| Error — T5 generation exception | Có (code) | Bắt `except Exception` → `generation_status.status="failed"`, reason chung "T5 generation failed; the checkpoint could not be loaded or generation did not complete." Không có error code/timeout HTTP; `/analyze` vẫn 200 | Che chi tiết lỗi (không log/không reason cụ thể); không có trạng thái "timeout" riêng |
| Timeout (nói chung) | **Không** | Không có timeout cho T5 call, không có timeout hiển thị phía GUI; chỉ NVD client có timeout 10s | Thiếu (GUI-05) |
| Missing data — ExploitDB metadata thiếu | Có | `METADATA_UNAVAILABLE`; HTML "Direct mapping unavailable ? METADATA_UNAVAILABLE: ExploitDB metadata is not ingested." | Có phân biệt với NO_MATCH, nhưng vẫn dính nhãn "DIRECT CVE MATCH" (GUI-01) |
| Missing data — semantic model thiếu | Có | `MODEL_UNAVAILABLE`; HTML "Semantic mapping unavailable ? MODEL_UNAVAILABLE: No valid precomputed Word2Vec mapping is available." | Như trên, vẫn nhãn "WORD2VEC SEMANTIC CANDIDATE" |
| Missing data — predictions/technique map thiếu | Một phần | `/health` counts 0; HTML hiện "Technique ? ExploitDB mapping is not available in this local dataset yet."; không có thông báo riêng cho predictions (GUI âm thầm dùng TF-IDF fallback, method hiển thị rõ "TF-IDF over CWE→CAPEC candidates") | Chấp nhận được; nên nêu rõ trên UI/health |
| Corrupt/hash mismatch (`DATA_ERROR`) | Có (code) | Direct: `DATA_ERROR` + message chi tiết exception. Semantic: `DATA_ERROR` + message tĩnh "No valid precomputed Word2Vec mapping is available." (không nói là lỗi hash/JSON) | Semantic message gây nhầm với MODEL_UNAVAILABLE (GUI-12) |
| Empty state — CAPEC unavailable | Có | CVE-2017-5638 hiển thị "CAPEC mapping unavailable" thay cho tiêu đề CAPEC | Có; câu fallback generation còn mâu thuẫn (GUI-10) |
| Empty state — semantic candidates rỗng (`NO_CANDIDATE_ABOVE_THRESHOLD`) | Có (template) | `index.html:192, 196-197`: "no candidate above threshold" / "NO SEMANTIC CANDIDATE ABOVE THRESHOLD"; runtime hiện tại rơi vào `CAPEC_UNAVAILABLE`/`MODEL_UNAVAILABLE` thay vì empty-state này | Template có; chưa quan sát runtime cho trường hợp 0 candidates với techniques có sẵn |
| Empty state — không có technique mapping | Có | `has_technique_mapping=false` → câu thông báo (có lỗi ký tự `?`) | Chấp nhận được |
| Invalid input — mô tả chỉ có khoảng trắng | Có | strip → coi như rỗng → `INSUFFICIENT_DESCRIPTION` | Tốt |
| Form preservation | **Không** | Sau POST (thành công hay lỗi), template render form rỗng (không truyền lại `cve_id`/`description` vào value/textarea) | Bất tiện khi demo/retry (GUI-05) |

## 2. Quan sát HTML thực tế (rút gọn)

- Empty/invalid/unknown chỉ hiện `section.panel.error`, không có nút quay lại (form vẫn ở phía trên trang nên vẫn dùng được).
- Với `POST /analyze`, HTTP status luôn 200 kể cả lỗi; chỉ `/api/analyze` trả 4xx/5xx. Nếu demo dùng trình duyệt, người xem không thấy status code mà thấy panel lỗi — chấp nhận được.
- Không có `role="alert"` / `aria-live` trên panel lỗi hay vùng kết quả (GUI-13).
- Không có nút "Clear" hay liên kết reset; form không có `required` attribute (submit rỗng vẫn gửi request → thấy lỗi INSUFFICIENT_DESCRIPTION — hợp lệ về chức năng).

## 3. Kết luận

- Các trạng thái lỗi nghiệp vụ chính (định dạng sai, unknown CVE, input rỗng, missing artifact/no match ExploitDB, mapping unavailable) **được xử lý và hiển thị phân biệt**, đáp ứng yêu cầu không lẫn missing data với no match ở mức status/message.
- Thiếu sót chính: **không có loading state**, **không có timeout/cancel cho T5**, **form không giữ input**, **nhãn section ExploitDB cố định sai khi không match/unavailable**, và **message unverified của description-only bị ẩn**.
