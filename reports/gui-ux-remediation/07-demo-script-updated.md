# 07 — Demo Script Updated (6 bước, Phase D.1)

Kịch bản demo dùng runtime hiện tại. **Chưa có browser rehearsal** trong Phase D.1; các giá trị dưới
đây lấy từ Flask test client trên checkout hiện tại (cùng route/template với server) và được ghi rõ
là “expected”, không phải quan sát trình duyệt.

## Chuẩn bị

```powershell
cd Vuln2Action-Lab
pip install -e ".[gui]"
python gui/app.py
# mở http://127.0.0.1:5000
```

- Mặc định là **reference/demo mode**: không dò/nạp checkpoint T5. Không cần workaround
  `--checkpoint .\missing-checkpoint` nữa.
- Chỉ khi muốn demo T5 thật mới chạy `python gui/app.py --checkpoint <thư mục checkpoint>`; D.1 không
  chạy T5 thật.
- `/health` kỳ vọng (checkout hiện tại): `cves=3`, `capecs=615`, `predictions=0`,
  `technique_mappings=0`, `generator=reference_only`, `generator_available=false`.
- Dữ liệu: 3 CVE demo fixture giả (`CVE-2024-0001..0003`, description `SAMPLE (fake):`) và 9 CVE thật
  trong `evaluation/datasets/retrieval_benchmark.json` (snapshot 2026-10-27). Full 114.560 CVE là
  external/unbundled, không có trong clean checkout.
- Không chạy exploit/PoC, Docker, NVD live; NVD lookup mặc định tắt.
- Nút ví dụ trên form chỉ là 4 CVE thật: `CVE-2021-44228`, `CVE-2017-5638`, `CVE-2014-6271`,
  `CVE-2022-22965`; nhãn ghi “snapshot records, not live NVD verification”.

---

## Bước 1 — Real CVE đủ dữ liệu: `CVE-2021-44228`

- **Input:** `CVE-2021-44228` (gõ hoặc bấm nút ví dụ), Analyze.
- **Thao tác:** Đọc lần lượt provenance → Weakness → CAPEC → hai nhánh ExploitDB → Generation.
- **Expected UI:**
  - badge `LOCAL BENCHMARK RECORD — snapshot, not live NVD verification`; không có badge fake.
  - CVE information: Resolution `RESOLVED_LOCAL`; Data source `local_retrieval_benchmark`;
    Source record `RET-007`; Source snapshot `2026-10-27`; CWE source `NVD 2.0 API, downloaded
    2026-10-27`; CWE `CWE-20, CWE-400, CWE-502, CWE-917`.
  - CAPEC: `Predicted CAPEC: CAPEC-136 — LDAP Injection`; ranking method
    `flask_tfidf_legacy`; similarity score `0.0746` ghi rõ “not a probability or confidence; not
    calibrated”; selection status `AVAILABLE`, candidate count `55`; warnings nêu CWE-917 không có
    relationship; candidates có tag direct/indirect, provenance, limitations.
  - ExploitDB direct: badge `DIRECT CVE MATCH EVIDENCE (metadata only)`, status `MATCHED`, 3 match
    (EDB-50590/…), field `codes`, source URL/hash/ingested at; câu “metadata evidence only; does not
    establish exploitability, verification, or version compatibility”.
  - ExploitDB semantic: badge `WORD2VEC SEMANTIC CANDIDATES (similarity only — not verified
    exploits)`, status `AVAILABLE`, candidate count 18, `PRECOMPUTED_LOOKUP`, model inference per
    request `no`, model hash `UNAVAILABLE_MODEL_WEIGHTS_NOT_RETAINED`, training corpus
    `LEGACY_TRANSDUCTIVE_TECHNIQUES_INCLUDED`, threshold lấy từ backend (provisional), candidates
    ghi similarity không phải xác suất.
  - Generation: `unavailable (unavailable)`, reason “Reference-only mode: no T5 checkpoint was
    explicitly configured…”; reference flow 3 phase từ CAPEC catalog, ghi “not generated”.
- **Expected backend/API status:** `POST /analyze` 200; `GET /api/analyze?cve_id=CVE-2021-44228` 200;
  `resolution.status=RESOLVED_LOCAL`, `record_kind=local_benchmark`;
  `capec_selection.status=AVAILABLE`; `direct_cve_mapping.status=MATCHED`;
  `technique_semantic_mapping.status=AVAILABLE`; `generation_status.status=unavailable`.
- **Provenance:** local retrieval benchmark snapshot 2026-10-27, record RET-007, CWE từ NVD snapshot;
  CAPEC canonical XML `Related_Weakness`; ExploitDB metadata snapshot hash + semantic mapping artifact
  hash; không có NVD live call.
- **Được phép kết luận:** hệ thống resolve CVE từ snapshot local có provenance; CAPEC là dự đoán
  indirect qua CWE bằng method đang cấu hình; ExploitDB direct là exact metadata match; semantic là
  candidate tương đồng precomputed, không chạy model lúc request.
- **Không được phép kết luận:** CAPEC-136 là ground truth CVE→CAPEC; score 0.0746 hay similarity là
  xác suất khai thác; EDB/candidate là exploit đã xác minh/chạy được; T5 đã sinh flow.

---

## Bước 2 — Real CVE không có CAPEC mapping: `CVE-2017-5638`

- **Input:** `CVE-2017-5638`, Analyze.
- **Thao tác:** Chỉ vào Weakness `CWE-755`, CAPEC unavailable, ExploitDB direct vẫn có kết quả độc
  lập, Generation unavailable.
- **Expected UI:**
  - badge `LOCAL BENCHMARK RECORD`; Source record `RET-002`; snapshot `2026-10-27`.
  - CAPEC section: selection status `MAPPING_UNAVAILABLE`, message “No CWE-to-CAPEC relationship
    candidates are available.”, warning CWE-755 không có relationship; **không** có CAPEC được chọn,
    **không** có candidate list, **không** có reference flow.
  - ExploitDB direct: badge `DIRECT CVE MATCH EVIDENCE (metadata only)`, status `MATCHED`, 2 match.
  - ExploitDB semantic: badge `SEMANTIC MAPPING NOT APPLICABLE — NO CAPEC TECHNIQUE TEXT`, status
    `CAPEC_UNAVAILABLE` (không có badge candidate success).
  - Generation: `unavailable`; câu “No generated flow is available and no CAPEC reference flow exists
    because CAPEC mapping is unavailable.” (không còn câu “flow below…” mâu thuẫn).
- **Expected backend/API status:** 200; `weakness_mapping.status=AVAILABLE` với CWE-755;
  `capec_selection.status=MAPPING_UNAVAILABLE`, `results=[]`; `direct_cve_mapping.status=MATCHED`;
  `technique_semantic_mapping.status=CAPEC_UNAVAILABLE`; `reference_flow=[]`.
- **Provenance:** benchmark RET-002, snapshot 2026-10-27; canonical CAPEC XML không có edge cho
  CWE-755; ExploitDB metadata exact match; không fallback sang capec.json.
- **Được phép kết luận:** thiếu liên kết CWE→CAPEC trong catalog local dẫn tới không có CAPEC mapping;
  hệ thống công khai unavailable thay vì bịa; ExploitDB metadata có 2 entry gắn CVE này.
- **Không được phép kết luận:** CVE-2017-5638 không có CAPEC trong thực tế; 2 EDB match là exploit đã
  xác minh/hoạt động; thiếu CAPEC là lỗi NVD.

---

## Bước 3 — Phân biệt `NO_MATCH` vs metadata unavailable: `CVE-2022-22965`

- **Input:** `CVE-2022-22965`, Analyze.
- **Thao tác:** Chỉ vào ExploitDB direct status `NO_MATCH`, CAPEC-35, semantic unavailable; so sánh
  với khái niệm `METADATA_UNAVAILABLE` (thiếu artifact) không xuất hiện ở đây.
- **Expected UI:**
  - badge `LOCAL BENCHMARK RECORD`; Source record `RET-008`; snapshot `2026-10-27`; CWE-94.
  - CAPEC: `CAPEC-35 — Leverage Executable Code in Non-Executable Files`, method
    `flask_tfidf_legacy`, similarity score `0.0567` (không phải xác suất), selection `AVAILABLE`,
    candidate count `3`; tag direct cho CAPEC-35 (CWE-94).
  - ExploitDB direct: badge `NO DIRECT CVE MATCH`, status `NO_MATCH`, match count 0, message
    “NO DIRECT EDB MATCH — No ExploitDB row lists this CVE id.”; câu “no-match result, not a missing
    artifact and not proof that no exploit exists”.
  - ExploitDB semantic: `SEMANTIC MAPPING NOT APPLICABLE — NO CAPEC TECHNIQUE TEXT`
    (`CAPEC_UNAVAILABLE`).
  - Generation/reference: unavailable; không có reference flow vì không có CAPEC? **Lưu ý runtime:**
  CAPEC-35 được chọn nhưng CAPEC-35 không có execution flow trong `capec.json` hiện tại ⇒ reference
  flow rỗng; UI ghi phase “No step in this phase…” (không bịa step).
- **Expected backend/API status:** 200; `direct_cve_mapping.status=NO_MATCH`, `match_count=0`;
  `capec_selection.status=AVAILABLE`, candidate count 3; `technique_semantic_mapping.status=
  CAPEC_UNAVAILABLE`; `reference_flow` rỗng (không có step).
- **Provenance:** benchmark RET-008; ExploitDB metadata snapshot không có CVE này trong `codes`;
  CAPEC canonical XML edge CWE-94.
- **Được phép kết luận:** snapshot ExploitDB metadata hiện tại không liệt kê CVE này trong `codes`
  (no match), khác với thiếu metadata/model (`METADATA_UNAVAILABLE`/`MODEL_UNAVAILABLE`); hệ thống
  không kết luận exploit không tồn tại ngoài đời.
- **Không được phép kết luận:** CVE không có exploit trên ExploitDB thực tế; không có exploit nghĩa là
  CVE không khai thác được; `NO_MATCH` là lỗi dữ liệu.

---

## Bước 4 — Unknown CVE: `CVE-2099-12345`

- **Input:** `CVE-2099-12345` (ID kiểm thử không tồn tại), Analyze.
- **Thao tác:** Quan sát panel lỗi; thử submit lại để thấy input được giữ.
- **Expected UI:** panel `Request error — NOT_IN_LOCAL_DATASET` (`role="alert"`), message
  “CVE-2099-12345 is not in the local reproduction dataset or local retrieval benchmark. Optional NVD
  lookup is disabled.”; input CVE/description vẫn còn; **không** render section CVE/CAPEC/ExploitDB/
  reference flow.
- **Expected backend/API status:** `POST /analyze` 200 (trang lỗi); `GET /api/analyze?cve_id=
  CVE-2099-12345` **404**, `error_code=NOT_IN_LOCAL_DATASET`.
- **Provenance:** không có record trong `cves.jsonl` (3 fake fixture) và retrieval benchmark (9 case);
  NVD live tắt mặc định.
- **Được phép kết luận:** hệ thống chỉ resolve CVE có trong local dataset/snapshot; không bịa record;
  NVD lookup tắt mặc định; input được giữ sau lỗi.
- **Không được phép kết luận:** CVE-2099-12345 là CVE thật; hệ thống đã thử tra NVD; hệ thống từ chối
  vì không có mạng.

---

## Bước 5 — Invalid CVE: `abc`

- **Input:** `abc`, Analyze.
- **Thao tác:** Quan sát panel lỗi định dạng; so sánh với bước 4.
- **Expected UI:** panel `Request error — INVALID_CVE_ID`; message “Enter a CVE ID in the form
  CVE-YYYY-NNNN (at least four sequence digits).”; input `abc` được giữ; không render kết quả.
- **Expected backend/API status:** `GET /api/analyze?cve_id=abc` **422**,
  `error_code=INVALID_CVE_ID`; `POST /analyze` 200 với panel lỗi.
- **Provenance:** không có lookup dataset; lỗi validate định dạng trước khi resolve.
- **Được phép kết luận:** phân biệt lỗi định dạng (422) với không tìm thấy trong local dataset (404);
  không có kết quả/CAPEC/ExploitDB giả.
- **Không được phép kết luận:** `abc` là CVE; hệ thống đã tra NVD; lỗi 422 là lỗi server.

---

## Bước 6 — Generation unavailable & giới hạn dữ liệu

- **Input:** quay lại `CVE-2021-44228` (hoặc trang kết quả hiện tại).
- **Thao tác:** Chỉ vào Generation status, reference flow, `/health`, và các giới hạn.
- **Expected UI:**
  - Generation status `unavailable (unavailable)` + reason “Reference-only mode: no T5 checkpoint was
    explicitly configured…” (hoặc `disabled` nếu khởi động bằng test/app có `enable_generation=False`).
  - “No generated flow is available. The flow below is a CAPEC reference flow, not T5 output.” khi có
    CAPEC; “Reference execution flow (CAPEC catalog, not generated)”.
  - Không có raw PoC snippet; nếu artifact có snippet, chỉ có card metadata “raw snippet withheld by
    GUI policy; KHÔNG được thực thi trong lab này”.
  - `/health` cho thấy `predictions=0`, `technique_mappings=0`, `generator=reference_only`.
- **Expected backend/API status:** `generation_status.status=unavailable`,
  `provider=unavailable`, `generated_flow=null`; `/health` 200 với các count trên.
- **Provenance:** không có checkpoint explicit; không load/không chạy T5; `predictions=0` và
  `technique_mappings=0` trong checkout; full 114.560-CVE dataset external/unbundled; 3 fake fixture
  được dán nhãn SAMPLE/FAKE; 9 CVE thật là benchmark snapshot.
- **Được phép kết luận:** GUI đang ở reference-only mode; phần unavailable/không kiểm chứng được công
  khai; semantic candidates là precomputed legacy transductive, không có model weights để tái tạo;
  score chỉ là similarity/ranking.
- **Không được phép kết luận:** GUI đã sinh flow bằng T5/AI; reference flow là kết quả model; dataset
  local là đầy đủ dataset paper 114.560 CVE; GUI có raw exploit code; score là xác suất khai thác.

---

## Giới hạn của kịch bản

- Chưa chạy browser thật/Playwright/screen reader; toàn bộ “Expected UI” là từ template + Flask test
  client, không phải rehearsal trình duyệt.
- Không chạy T5 inference/checkpoint loading thật; nhánh T5 chỉ được kiểm bằng spy/module giả.
- Số liệu runtime phụ thuộc artifact local hiện có; nếu ingest lại ExploitDB hoặc build predictions/
  technique map, candidate count/hash có thể thay đổi — khi đó đọc lại `/health` và status thực tế,
  không hardcode số trong slide.
