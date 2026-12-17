# 07 — Demo Script (5–7 phút)

## Chuẩn bị trước demo (bắt buộc)

1. Khởi động lại GUI với generator TẮT để tránh lazy-load T5 (GUI-04):

```powershell
cd Vuln2Action-Lab
python gui/app.py --checkpoint .\missing-checkpoint
```

(Đường dẫn không tồn tại ⇒ `generator=None` ⇒ mọi request trả `generation_status=unavailable`, phản hồi nhanh.)

2. Mở `http://127.0.0.1:5000`. Kiểm tra `http://127.0.0.1:5000/health` thấy `"cves":3,"capecs":615,"predictions":0,"technique_mappings":0`.
3. **Không bấm 2 nút ví dụ `CVE-2024-0001` / `CVE-2024-0002`** vì đây là sample CVE giả (GUI-03). Gõ tay CVE thật.
4. Không chạy exploit/PoC, không Docker, không gọi NVD (mặc định tắt). Tất cả dữ liệu local read-only.
5. Lưu ý cách trình bày tránh 3 lỗi UI đã biết:
   - Bỏ qua dòng `Label:` của ExploitDB; chỉ đọc dòng `Status:` / `Mapping:` / message (GUI-01).
   - Không dùng description-only làm ví dụ chính (GUI-02).
   - Nếu gặp CVE không direct match, chỉ vào dòng `NO DIRECT EDB MATCH` và `Status: NO_MATCH` (GUI-01).

**Nội dung real CVE có sẵn trong local:**

| CVE thật | Nguồn local | CAPEC mapping | ExploitDB direct | ExploitDB semantic |
|---|---|---|---|---|
| CVE-2021-44228 | retrieval_benchmark RET-007, snapshot 2026-10-27 | CAPEC-136 (TF-IDF, score 0.0746) | MATCHED 3 | AVAILABLE 18 candidates |
| CVE-2017-5638 | retrieval_benchmark RET-002 | MAPPING_UNAVAILABLE (CWE-755 không có edge) | MATCHED 2 | CAPEC_UNAVAILABLE |
| CVE-2014-6271 | retrieval_benchmark RET-001 | CAPEC-88 (TF-IDF) | MATCHED 23 | AVAILABLE 24 candidates |
| CVE-2022-22965 | retrieval_benchmark RET-008 | CAPEC-35 (TF-IDF) | NO_MATCH | CAPEC_UNAVAILABLE |

---

## Kịch bản từng bước

### Bước 0 (0:00–0:45) — Mở đầu bài toán

- **Thao tác người trình bày:** Mở `http://127.0.0.1:5000`, chỉ vào tiêu đề, mô tả ngắn bài toán CVE → CWE → CAPEC → execution flow và nguyên tắc GUI local, read-only, không thực thi exploit.
- **Kết quả mong đợi:** Trang chủ có form CVE ID + textarea mô tả; footer "Localhost only...".
- **Backend/API được gọi:** `GET /` (Flask `index()`), dữ liệu `data/processed/reproduction/*`.
- **Dữ liệu được sử dụng:** Template + catalog CAPEC local (615), 3 CVE sample giả (không dùng).
- **Người xem CÓ THỂ kết luận:** Đây là công cụ tra cứu/trình bày local, không kết nối mạng mặc định (NVD optional disabled), không chạy mã.
- **Người xem KHÔNG ĐƯỢC kết luận:** GUI là sản phẩm tự động khai thác; GUI đã xác thực exploit; nút ví dụ là CVE thật.

### Bước 1 (0:45–2:00) — Real CVE có đủ dữ liệu: `CVE-2021-44228`

- **Thao tác người trình bày:** Gõ `CVE-2021-44228` vào ô CVE ID (không bấm nút ví dụ), bấm Analyze. Đọc lần lượt:
  - Resolution `RESOLVED_LOCAL`, Data source `local_retrieval_benchmark`, Source file `evaluation/datasets/retrieval_benchmark.json`, Source record `RET-007`, Source snapshot `2026-10-27`, CWE source `NVD 2.0 API, downloaded 2026-10-27`.
  - Weakness mapping: `CWE-20, CWE-400, CWE-502, CWE-917`.
  - CAPEC: `CAPEC-136` (score 0.0746), kind `indirect_cwe_to_capec_prediction`, method `TF-IDF over CWE→CAPEC candidates`, message "CAPEC is a scored prediction ... not CVE→CAPEC ground truth."
  - ExploitDB direct: Status `MATCHED`, 3 matches (EDB-50590, …), `matched CVE-2021-44228 in field codes`, source hash/ingested at.
  - ExploitDB semantic: `AVAILABLE`, execution `PRECOMPUTED_LOOKUP`, model inference per request `no`, model hash `UNAVAILABLE_MODEL_WEIGHTS_NOT_RETAINED`, training corpus `LEGACY_TRANSDUCTIVE_TECHNIQUES_INCLUDED`, threshold `0.35 (provisional...)`, 18 candidates kèm similarity score.
  - Generation status: `unavailable (unavailable)` kèm lý do (vì đã tắt checkpoint khi khởi động).
- **Kết quả mong đợi:** HTTP 200; các section trên hiển thị đúng giá trị như mô tả; reference flow 3 phase CAPEC-136.
- **Backend/API được gọi:** `POST /analyze` → `CveResolver.resolve` (local retrieval benchmark) → `TfidfCapecSelector` → `build_exploitdb_view` (direct + semantic lookup) → render Jinja2.
- **Dữ liệu được sử dụng:** `evaluation/datasets/retrieval_benchmark.json` (case RET-007), `data/processed/reproduction/capec.json`, `data/external/exploitdb/metadata.jsonl` (+`manifest.json`), `data/processed/exploitdb_mapping/technique_edb_word2vec.jsonl` (+`mapping_manifest.json`).
- **Người xem CÓ THỂ kết luận:** Hệ thống resolve CVE từ snapshot local có provenance rõ; CWE/CAPEC là dự đoán gián đoạn qua CWE bằng TF-IDF; ExploitDB direct là exact ID metadata match; semantic là candidate tương đồng từ mapping precomputed (không chạy model lúc request), không phải bằng chứng exploit; lab validation chưa có.
- **Người xem KHÔNG ĐƯỢC kết luận:** CAPEC-136 là mapping CVE→CAPEC ground truth; similarity score 0.0746 hay score semantic là xác suất khai thác; các EDB/candidate nghĩa là PoC chạy được với CVE này; T5 đã sinh flow.

### Bước 2 (2:00–3:15) — Real CVE có mapping CAPEC unavailable: `CVE-2017-5638`

- **Thao tác người trình bày:** Xóa ô CVE, nhập `CVE-2017-5638`, Analyze. Chỉ vào tiêu đề "CAPEC mapping unavailable"; Weakness `CWE-755`; ExploitDB direct Status `MATCHED` 2 matches; semantic `CAPEC_UNAVAILABLE`; "No CAPEC reference flow is available..."; Generation `unavailable`.
- **Kết quả mong đợi:** Không có CAPEC được chọn; không bịa flow; direct match vẫn hiển thị độc lập; câu cảnh báo semantic không có candidate.
- **Backend/API được gọi:** `POST /analyze` → resolver trả RET-002 → CWE-755 không có `related_cwe_ids` edge trong CAPEC catalog → `capec_mapping.status=MAPPING_UNAVAILABLE`, `selected_capec_id=None`; ExploitDB direct MATCHED 2; semantic technique_texts rỗng → `CAPEC_UNAVAILABLE`.
- **Dữ liệu được sử dụng:** `retrieval_benchmark.json` RET-002; `capec.json`; `exploitdb/metadata.jsonl`; `exploitdb_mapping/technique_edb_word2vec.jsonl`.
- **Người xem CÓ THỂ kết luận:** Thiếu liên kết CWE→CAPEC trong catalog local dẫn tới không có CAPEC mapping; hệ thống công khai trạng thái unavailable thay vì bịa kết quả; ExploitDB metadata có 2 entry gắn CVE này.
- **Người xem KHÔNG ĐƯỢC kết luận:** CVE-2017-5638 không có CAPEC trong thực tế; 2 EDB match là exploit đã xác minh/hoạt động; thiếu CAPEC là lỗi dữ liệu NVD.

### Bước 3 (3:15–4:15) — Phân biệt NO_MATCH vs metadata unavailable: `CVE-2022-22965`

- **Thao tác người trình bày:** Nhập `CVE-2022-22965`, Analyze. Chỉ vào phần ExploitDB:
  - dòng `Status: NO_MATCH`, message `NO DIRECT EDB MATCH ? No ExploitDB row lists this CVE id.`, match count 0.
  - Lưu ý nói rõ: dòng `Label: DIRECT CVE MATCH` phía trên là **lỗi hiển thị đã biết (GUI-01)**; trạng thái đúng nằm ở dòng Status/Message. (Nếu muốn tránh hoàn toàn, dùng `CVE-2014-6271` cho direct match và bỏ bước 3.)
  - CAPEC-35 là dự đoán TF-IDF; semantic `CAPEC_UNAVAILABLE`.
- **Kết quả mong đợi:** JSON `direct_cve_mapping.status="NO_MATCH"`, `match_count=0`; HTML hiện Status NO_MATCH + message không tìm thấy; đây khác với `METADATA_UNAVAILABLE` (khi thiếu file metadata).
- **Backend/API được gọi:** `POST /analyze` → `DirectCveMapper.map("CVE-2022-22965")` → không có row trong `by_cve` → NO_MATCH; semantic `CAPEC_UNAVAILABLE`.
- **Dữ liệu được sử dụng:** `retrieval_benchmark.json` RET-008; `capec.json`; `exploitdb/metadata.jsonl`; `exploitdb_mapping/technique_edb_word2vec.jsonl`.
- **Người xem CÓ THỂ kết luận:** Snapshot ExploitDB metadata hiện tại không liệt kê CVE này trong field `codes` (no match), khác với trường hợp thiếu metadata/model (`METADATA_UNAVAILABLE`/`MODEL_UNAVAILABLE`); hệ thống không kết luận exploit không tồn tại ngoài đời.
- **Người xem KHÔNG ĐƯỢC kết luận:** CVE không có exploit trên ExploitDB thực tế; không có exploit nghĩa là CVE không khai thác được; nhãn "DIRECT CVE MATCH" (do lỗi GUI-01) là kết quả đúng.

### Bước 4 (4:15–5:00) — Unknown CVE & invalid input

- **Thao tác người trình bày:** Nhập `CVE-2099-12345`, Analyze → panel lỗi `NOT_IN_LOCAL_DATASET` + message "not in the local reproduction dataset or local retrieval benchmark. Optional NVD lookup is disabled." Sau đó nhập `abc` → panel `INVALID_CVE_ID` + hướng dẫn định dạng `CVE-YYYY-NNNN`.
- **Kết quả mong đợi:** Không có section CAPEC/ExploitDB nào được render; chỉ panel lỗi; HTTP (nếu gọi `/api/analyze`) lần lượt 404 và 422.
- **Backend/API được gọi:** `POST /analyze` → `CveResolver.resolve` (NVD disabled nên không gọi mạng) → lỗi; `GET /api/analyze` tương ứng 404/422.
- **Dữ liệu được sử dụng:** `cves.jsonl` (3 fake), `retrieval_benchmark.json` (9 case) — không có trong cả hai.
- **Người xem CÓ THỂ kết luận:** Hệ thống chỉ resolve CVE có trong local dataset/snapshot; NVD lookup tắt mặc định; không bịa record; phân biệt lỗi định dạng vs không tìm thấy.
- **Người xem KHÔNG ĐƯỢC kết luận:** CVE-2099-12345 là CVE thật (đây chỉ là ID kiểm thử không tồn tại); hệ thống đã thử tra NVD; hệ thống từ chối vì không có mạng.

### Bước 5 (5:00–5:45) — Mapping/generation unavailable & provenance

- **Thao tác người trình bày:** Quay lại `CVE-2021-44228` (hoặc F5 trang kết quả), chỉ vào:
  - Generation status `unavailable (unavailable)` + lý do "T5 checkpoint and generated-flow wiring are not available..." + "No generated flow is available. The flow below is a CAPEC reference flow, not T5 output."
  - Reference flow ghi "Reference execution flow (CAPEC catalog, not generated)".
  - Các hash/provenance: Source SHA-256, Metadata JSONL hash status `VERIFIED`, Mapping artifact hash status, Model SHA-256 `UNAVAILABLE_MODEL_WEIGHTS_NOT_RETAINED`, Threshold `provisional (fixed before evaluation)`.
  - Nêu rõ: trong checkout này `predictions=0`, `technique_mappings=0` (có thể mở `/health` minh họa), nên CAPEC dùng TF-IDF fallback và reference flow không có exploit_id/snippet.
- **Kết quả mong đợi:** Trang hiển thị đúng trạng thái unavailable/fallback; không có "generated flow"; không có PoC snippet.
- **Backend/API được gọi:** `POST /analyze` / `GET /health`; nếu chạy với `--checkpoint .\missing-checkpoint` thì `create_app` không tạo generator.
- **Dữ liệu được sử dụng:** `data/processed/reproduction/*` (không có predictions/technique map), `exploitdb_mapping/mapping_manifest.json`, `exploitdb/manifest.json`.
- **Người xem CÓ THỂ kết luận:** Hệ thống công khai phần nào unavailable/không kiểm chứng được; không có T5 generation trong cấu hình demo này; không có model weights để tính lại hash; semantic candidates là legacy transductive precomputed, có hash kiểm tra artifact.
- **Người xem KHÔNG ĐƯỢC kết luận:** GUI đã sinh flow bằng AI/T5; reference flow là kết quả model; dataset local là đầy đủ dataset paper (114.560 CVE); GUI có exploit code (trong checkout này không render snippet).

### Bước 6 (5:45–6:30) — Giới hạn & kết luận

- **Thao tác người trình bày:** Tóm tắt giới hạn:
  - Dataset reproduction hiện tại là demo fixture 3 CVE giả + 9 CVE thật từ retrieval benchmark (CWE nhãn NVD, snapshot 2026-10-27); không phải dataset paper đầy đủ.
  - CAPEC mapping là dự đoán gián đoạn qua CWE/TF-IDF (hoặc description-only), không phải ground truth CVE→CAPEC.
  - ExploitDB direct chỉ là metadata exact match; semantic chỉ là similarity candidate từ mapping precomputed; `is_verified_exploit=false`; chưa có lab validation/PoC execution.
  - GUI read-only, không thực thi exploit, không tải dữ liệu; NVD mặc định tắt.
  - Các lỗi UI đã biết cần sửa trước khi bảo vệ: nhãn ExploitDB tĩnh (GUI-01), nút ví dụ fake (GUI-03), help text T5 (GUI-04), ký tự `?` (GUI-07), docs lỗi thời (GUI-06).
- **Kết quả mong đợi:** Người xem nắm được hệ thống làm gì/chưa làm gì đúng với bằng chứng.
- **Backend/API được gọi:** Không (tóm tắt).
- **Dữ liệu được sử dụng:** Các quan sát ở bước 1–5.
- **Người xem CÓ THỂ kết luận:** Đồ án có pipeline tra cứu local với provenance trung thực; các nhánh prediction/metadata được tách bạch; biết rõ giới hạn chưa validated.
- **Người xem KHÔNG ĐƯỢC kết luận:** Hệ thống tự động khai thác/kiểm chứng exploit; kết quả đã được lab validate; candidate similarity đồng nghĩa khả năng khai thác thành công.

## Phương án thay thế nếu không muốn gặp lỗi GUI-01

Dùng `CVE-2014-6271` ở bước 1 (CAPEC-88, direct MATCHED 23, semantic AVAILABLE 24) và `CVE-2021-44228` ở bước 2 (CAPEC-136, MATCHED 3, AVAILABLE 18); bỏ `CVE-2022-22965` (NO_MATCH) để tránh nhãn sai, hoặc dành riêng bước 3 làm slide "known UI defect".
