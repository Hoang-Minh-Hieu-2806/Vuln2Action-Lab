# 01 — C.4.1 Shared CAPEC Contract ↔ GUI Integration Audit

Phạm vi: chỉ đọc/hiển thị. Không sửa `src/vuln2action/mapping/shared_capec.py`, relationship
provider, candidate generator, ranking strategies, FastAPI routes, core CVE resolver, dataset,
benchmark labels hay checkpoint. Nguồn contract: `reports/capec-shared-service/06-response-contract.md`,
`13-final-audit.md`, `18-phase-c4-closure.md`, source `shared_capec.py`.

## 1. Contract backend C.4.1 (nguyên trạng)

`CapecSelection.model_dump()` trả:

- `status`: `AVAILABLE` / `MAPPING_UNAVAILABLE` / `SOURCE_UNAVAILABLE` / lỗi khác
- `message`, `ranking_method`, `candidate_count`
- `results[]`: `capec_id`, `name`, `description`, `status` (lifecycle CAPEC), `rank`, `score`,
  `ranking_method`, `is_direct_relationship`, `relationship_source`, `relationship_type`,
  `related_cwe_ids`, `relationship_evidence`, `explanation`
- `source_provenance` (relationship source/path/SHA-256/version/date, CWE catalog, counts,
  `status_policy`), `warnings`, `limitations`.

Flask giữ envelope cũ và thêm `capec_selection` + `capec_mapping.shared_selection`. FastAPI giữ
`cwe_mapping`/envelope cũ và dùng cùng service. Ranking policy vẫn **UNDECIDED** — GUI không được
tự chọn/khai báo policy chính thức.

## 2. GUI dùng contract như thế nào

| Contract field | Nơi GUI lấy | Cách hiển thị | Đánh giá |
|---|---|---|---|
| `capec_selection.status` | `gui/app.py:400-414` (`selection.model_dump()`) | badge cảnh báo khi `!= AVAILABLE`; section “Selection status” | Đúng; không biến unavailable thành success |
| `ranking_method` | `result.capec_selection.ranking_method` | header “Ranking method”, summary candidates, từng candidate | Không hardcode; đúng method thực tế |
| `candidate_count` | selection | “candidate count”, “showing N of M” | Không che số lượng |
| `results[].capec_id/name` | `app.py:420-428` copy nguyên row | danh sách candidate + selected CAPEC | Đúng |
| `results[].description` | copy nguyên row | dòng `candidate-description` mới | Đúng, không cắt thành claim khác |
| `results[].status` | copy nguyên row | “status {{ candidate.status }}” | Lifecycle CAPEC hiển thị riêng |
| `rank`, `score` | backend | “#rank”, “similarity score … (not a probability)” | Score là ranking score, không phải xác suất |
| `ranking_method` (row) | backend | metadata từng candidate | Không gán nhầm TF-IDF/Word2Vec |
| `is_direct_relationship` | backend boolean | tag “direct Related_Weakness evidence” **hoặc** “ranked prediction — no direct relationship…” | Phân biệt direct vs indirect bằng field backend, không suy từ score |
| `relationship_source`, `relationship_type`, `related_cwe_ids` | backend | metadata dòng candidate | Provenance rõ |
| `explanation` | backend | dòng muted | Không tự viết explanation thay backend |
| `source_provenance` | selection | `<details>` liệt kê key/value (gồm `source_sha256`, counts, policy) | Provenance thật |
| `warnings` | selection | khối warning | Hiển thị đầy đủ |
| `limitations` | selection | `<details>` | Có disclaimer ranking ≠ probability/ground truth |
| `capec_mapping.shared_selection` | `app.py:648` | API JSON (legacy envelope) | Backward-compatible, cùng object với `capec_selection` |

### 2.1 Direct relationship vs indirect prediction

- Tag direct/indirect lấy trực tiếp từ `candidate.is_direct_relationship`.
- `explanation` và `relationship_evidence` do backend cung cấp; GUI không tự tạo “ground truth”.
- Description-only: candidates có `is_direct_relationship=false`, `related_cwe_ids=[]`; GUI hiển thị
  “ranked prediction — no direct relationship to this input's CWE set”; header ghi rõ
  “description-similarity ranking, not CVE→CAPEC ground truth”.
- Không có chỗ nào cộng score CAPEC với score ExploitDB hoặc biến score thành confidence.

### 2.2 Source/status không phải success

- Khi `capec_selection.status != AVAILABLE`: badge `CAPEC <STATUS>` + câu
  “this is not a successful CAPEC mapping…”. Không render candidate list nếu `results` rỗng.
- Khi canonical XML không load được ở `create_app` (`capec_service=None`): `analyze()` tạo payload
  presentation `SOURCE_UNAVAILABLE` với message “Canonical CAPEC XML relationship source is
  unavailable.”, `results=[]`, warning “Relationship fallback to capec.json is disabled.”
  (fallback không được bật lại). Đây là payload GUI-only thay cho `CapecSelection` không tồn tại;
  status không thể thành công, không có candidate giả.
- `MAPPING_UNAVAILABLE` (ví dụ CVE-2017-5638, CWE-755 không có edge) hiển thị nguyên trạng, không
  tạo CAPEC/flow.

### 2.3 Backward compatibility

- API vẫn giữ `capec_mapping.status/kind/method/source/evidence/selected_capec_id/score/
  candidate_ranking_method/message`; thêm `shared_selection`.
- `candidates` (legacy view) giờ copy **toàn bộ** row contract và thêm alias cũ
  `cwe_ids`/`evidence_sources`; không mất field nào của service.
- `flow` = `reference_flow` giữ nguyên; `generation_status` tách biệt.

## 3. Contract gaps / observations (không sửa backend trong D.1)

1. **Unavailable selection không có object service**: khi `SharedCapecService` không khởi tạo được,
   GUI phải tự dựng payload `SOURCE_UNAVAILABLE`. Payload có đủ status/message/warnings nhưng
   `limitations=[]` và `source_provenance={}` (không có gì để trích). Không gây hiểu nhầm success;
   nếu muốn contract thuần nhất, backend có thể cung cấp helper “unavailable selection” ở phase sau.
2. **Semantic ExploitDB `DATA_ERROR` message backend còn generic** (“No valid precomputed Word2Vec
   mapping is available.”). GUI bổ sung câu giải thích integrity ở template (xem `05-low-findings-remediation.md`,
   GUI-12); message gốc trong JSON không đổi vì ngoài scope D.1. Đề xuất phase backend sau: trả
   message riêng cho `DATA_ERROR` vs `MODEL_UNAVAILABLE`.
3. **Legacy `candidates` chỉ top 12** trong khi `capec_selection.results` đầy đủ (55/615). GUI ghi rõ
   “showing 12 of <candidate_count>”, không trình bày 12 như toàn bộ candidate set; API vẫn có đủ
   results để kiểm toán.
4. **Description-only + ExploitDB direct**: backend `DirectCveMapper.map("")` trả `INVALID_CVE`; GUI
   presentation đổi view thành `NOT_APPLICABLE` (`gui/app.py:561-571`) mà không sửa mapper. Nếu muốn
   FastAPI/CLI cùng semantics, cần patch backend riêng — D.1 không làm.
5. **Ranking policy UNDECIDED**: GUI hiển thị đúng method đang cấu hình (`flask_tfidf_legacy` mặc
   định), không tuyên bố method nào “đúng nhất”; score giữa các method không so sánh như xác suất.

## 4. Bằng chứng kiểm thử

- `tests/unit/test_gui_remediation.py::test_capec_selection_contract_fields_render_without_override`
  — field set contract, `shared_selection == capec_selection`, `candidate_ranking_method == method`,
  candidate description/explanation/direct tag/provenance/limitations render.
- `…::test_source_unavailable_capec_status_is_not_success` — `SOURCE_UNAVAILABLE`, không candidate,
  không reference flow, cảnh báo “not a successful CAPEC mapping”.
- `…::test_description_only_is_marked_unverified_and_not_invalid_cve` — description-only candidates
  hiển thị với method thật.
- `tests/unit/test_capec_shared_api_contract.py` (C.4.1 cross-API matrix, 100 cases) — pass trong
  regression D.1.
- Toàn bộ scope D.1: **330 passed / 0 failed / 0 skipped / 0 deselected** (xem `08-test-results.md`).

## 5. Kết luận

**PASS — tích hợp đúng contract C.4.1 ở lớp GUI.** Không sửa backend, không hardcode ranking
method/policy, không biến prediction thành ground truth, không biến `SOURCE_UNAVAILABLE`/
`MAPPING_UNAVAILABLE` thành success. Các gap còn lại là cải tiến backend ngoài scope, đã ghi rõ.
