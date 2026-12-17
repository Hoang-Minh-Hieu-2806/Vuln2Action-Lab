# 03 — Backend ↔ Frontend Consistency

Đối chiếu JSON trả bởi `analyze()` (`gui/app.py:486-579`) / `/api/analyze` với những gì `gui/templates/index.html` thực sự render. Không có JavaScript/API client ở frontend; HTML được render server-side từ cùng dict `result`.

## 1. Bảng đối chiếu field → hiển thị

| Backend field | Hiển thị trên HTML | Nhất quán? |
|---|---|---|
| `cve_id` | `CVE information → ID`, header dưới tiêu đề | Có (description-only hiện `(description input)` gây nhầm — GUI-02) |
| `description` | `CVE information → Description` | Có |
| `resolution.status` (`RESOLVED_LOCAL`, `DESCRIPTION_ONLY`, ...) | `Resolution` | Có |
| `resolution.provider` | `Data source` (fallback `"Unavailable"`) | Có |
| `resolution.source_uri`, `source_record_id`, `source_snapshot`, `cwe_source`, `resolved_at` | Hiển thị nếu có | Có |
| `resolution.message` | **KHÔNG hiển thị** | **Không** — description-only message "the description is unverified user input" bị ẩn (GUI-02) |
| `cve_information.published/modified/vuln_status/cvss` | Hiển thị | Có |
| `cve_information.products/cpe/references/cwe_ids` | Hiển thị nếu có | Có |
| `weakness_mapping.*` | Section Weakness mapping | Có |
| `capec_mapping.status`, `method`, `kind`, `source`, `candidate_ranking_method` | Section CAPEC mapping + badge `kind` | Có |
| `capec_mapping.message` | `p.muted` trong CAPEC mapping | Có |
| `capec_mapping.score` / `result.score` | `score {{ "%.4f" }}` (header), `Selected prediction: CAPEC-... (0.xxxx)` | Có hiển thị nhưng chỉ ghi "score", không nói rõ là similarity score — dễ đọc thành xác suất (GUI-05) |
| `capec_mapping.evidence` | Quyết định render `<details>` chứa `result.candidates` | Một phần: description-only có `candidates` nhưng `evidence=[]` → danh sách ranking bị ẩn (GUI-11) |
| `candidates[]` (top 12 TF-IDF) | Chỉ render khi `capec_mapping.evidence` truthy; hiển thị `TF-IDF score`, CWE, evidence sources | Có cho CVE path; ẩn cho description-only |
| `result.method` | Header `{{ result.method }} — score ...` | Có; khi precomputed Word2Vec thì `method="precomputed Word2Vec"` nhưng `candidate_ranking_method` vẫn là TF-IDF (GUI-11) |
| `selected_capec_id/name/description` | H2 + `.cap-desc` | Có (khi không có → "CAPEC mapping unavailable") |
| `flow` / `reference_flow` | Section "Reference execution flow (CAPEC catalog, not generated)" | Có; cảnh báo không phải T5 output |
| `flow[].steps[].techniques[].exploit_id/description/score` | `? EDB-...: desc (score)` khi có technique map | Dormant (file technique map thiếu); ký tự `?` sai (GUI-07) |
| `flow[].steps[].exploit_code` | Khối cảnh báo + `<pre><code>` snippet | Dormant; xung đột footer/docs "no exploit source code" (GUI-06) |
| `generated_flow` | Section "Generated flow (provider)" nếu có | Có; chưa quan sát runtime do không chạy T5 |
| `generation_status.provider/status/reason/checkpoint_id/checkpoint_sha256/provenance_status/input_protocol/context_sources` | Div `.generation-status` | Có |
| `has_technique_mapping` | Nếu false → "Technique ? ExploitDB mapping is not available in this local dataset yet." | Có (nhưng `?` sai — GUI-07) |
| `exploitdb.direct_cve_mapping.status`, `matches`, `source_url`, `source_hash`, `metadata_artifact_hash_status`, `ingested_at`, `message` | Section "ExploitDB — direct CVE match" | Có, trừ nhãn in đậm "Label: DIRECT CVE MATCH" **luôn cố định** bất kể status (GUI-01) |
| `direct_cve_mapping.mapping_type`, `mapping_method` | Hiển thị | Có |
| `direct_cve_mapping.is_verified_exploit=false`, `limitations` | Không in field trực tiếp; có câu cảnh báo tương đương "This does not establish exploitability or version compatibility." | Tạm ổn (cảnh báo text hiển thị) |
| `exploitdb.technique_semantic_mapping.status`, `mapping_method`, `technique_source`, `threshold`, `config.threshold_status`, `execution_mode`, `model_inference_per_request`, `model_name`, `model_hash`, `training_corpus_status`, `source_hash`, `mapping_artifact_hash_status`, `techniques[].candidates[]` | Section "ExploitDB — Word2Vec semantic candidates" | Có; nhãn "Label: WORD2VEC SEMANTIC CANDIDATE" cũng cố định bất kể status (GUI-01) |
| `technique_semantic_mapping.message` | Chỉ hiện ở nhánh `else` khi không có techniques; với `NO_CANDIDATE_ABOVE_THRESHOLD` chỉ hiện câu cố định "NO SEMANTIC CANDIDATE ABOVE THRESHOLD" | Chấp nhận được; thông điệp "not a verified CVE-to-exploit relationship" hiện tĩnh trong đoạn `p.muted` |
| HTML tĩnh footer | "Dataset: CVE/CWE/CAPEC/ExploitDB metadata and descriptions; no exploit source code." | Không nhất quán với khả năng render `exploit_code` trong template (GUI-06) |

## 2. Nhất quán Flask GUI vs FastAPI

- GUI **không** gọi FastAPI; hai backend tồn tại song song với schema khác nhau:
  - GUI `/api/analyze`: `cve_information`, `weakness_mapping`, `capec_mapping` (status/kind/method/score/evidence…), `reference_flow`, `generated_flow`, `generation_status`, `exploitdb`.
  - FastAPI `/analysis/resolve/{cve_id}`: `resolution`, `cwe_mapping`, `capec_mapping` (candidates), `workflow` (`kind`, `provider`, `validation_status`, `record` hoặc `GENERATION_UNAVAILABLE`), `exploitdb`, `contexts`.
- Do GUI không dùng FastAPI, các khác biệt schema không gây lỗi UX trực tiếp; tuy nhiên tài liệu/người trình bày cần nói rõ GUI là Flask local độc lập.
- `GET /health` của GUI chỉ báo `cves`, `capecs`, `predictions`, `technique_mappings`; không báo trạng thái ExploitDB direct/semantic hay generator. Người trình bày không thể xác nhận nhanh metadata/model availability từ UI (phải thử analyze hoặc đọc file). (Đưa vào khuyến nghị, không phải finding vì đây là thiết kế health tối giản.)

## 3. Giá trị runtime quan sát được (khớp giữa JSON và HTML)

| Input | JSON (rút gọn) | HTML (rút gọn) |
|---|---|---|
| `CVE-2021-44228` | `RESOLVED_LOCAL / local_retrieval_benchmark`; CAPEC-136 0.0746; direct MATCHED 3; semantic AVAILABLE 18 | "Selected prediction: CAPEC-136 (0.0746)"; "Label: DIRECT CVE MATCH" + status MATCHED; "Label: WORD2VEC SEMANTIC CANDIDATE" + AVAILABLE |
| `CVE-2017-5638` | `RESOLVED_LOCAL`; CAPEC `MAPPING_UNAVAILABLE`, selected None; direct MATCHED 2; semantic `CAPEC_UNAVAILABLE` | "CAPEC mapping unavailable"; "Semantic mapping unavailable ? CAPEC_UNAVAILABLE..." |
| `CVE-2022-22965` | `RESOLVED_LOCAL`; CAPEC-35 0.0567; direct `NO_MATCH`; semantic `CAPEC_UNAVAILABLE` | "Label: DIRECT CVE MATCH" **+** "NO DIRECT EDB MATCH ? No ExploitDB row lists this CVE id" (mâu thuẫn — GUI-01) |
| `CVE-2024-0001` | `RESOLVED_LOCAL / local_reproduction_dataset`; CAPEC-591 0.2309; direct `NO_MATCH`; semantic AVAILABLE 30 | Description "SAMPLE (fake): ..." + "Label: DIRECT CVE MATCH" + NO_MATCH (GUI-01, GUI-03) |
| `CVE-2099-12345` | 404 `NOT_IN_LOCAL_DATASET` | Panel lỗi `NOT_IN_LOCAL_DATASET : ... Optional NVD lookup is disabled.` |
| `not-a-cve` | 422 `INVALID_CVE_ID` | Panel lỗi `INVALID_CVE_ID : Enter a CVE ID ...` |
| description-only | 200 `DESCRIPTION_ONLY`; cve_id `(description input)`; CAPEC-253; direct `INVALID_CVE`; semantic `CAPEC_UNAVAILABLE` | "CVE information ID: (description input)"; không có message "unverified user input"; "Direct mapping unavailable ? INVALID_CVE..." |
| missing ExploitDB artifacts | direct `METADATA_UNAVAILABLE`; semantic `MODEL_UNAVAILABLE` | Vẫn "Label: DIRECT CVE MATCH" / "Label: WORD2VEC SEMANTIC CANDIDATE" + dòng "unavailable" tương ứng |

## 4. Kết luận consistency

- Phần lớn field quan trọng (status, provenance, counts, candidate scores) được truyền đúng từ backend ra HTML.
- Các lệch chính: nhãn tĩnh không phụ thuộc status (GUI-01), ẩn `resolution.message` cho description-only (GUI-02), nhãn "score" dễ hiểu là xác suất (GUI-05), điều kiện render candidates dựa vào `evidence` (GUI-11), footer/docs mâu thuẫn khả năng hiển thị PoC snippet (GUI-06).
