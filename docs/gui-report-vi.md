# Báo cáo Flask GUI

Cập nhật: 2026-12-17 (Phase D.1 — GUI/UX remediation)
Nhánh: `main` · HEAD: `407dc05` (chưa commit thay đổi Phase D.1)
App: `gui/app.py`

> Ghi chú lịch sử: báo cáo cũ ngày 2026-11-05 mô tả nhánh `feature/paper-reproduction` và
> dataset paper 114.560 CVE. Các số liệu đó là của **dataset paper riêng, không đi kèm
> clean checkout**. Tài liệu này mô tả đúng runtime hiện tại của GUI.

## 1. Chạy local

```bash
pip install -e ".[gui]"
python gui/app.py
```

Mở `http://127.0.0.1:5000`. App chỉ bind `127.0.0.1`, không tự gọi mạng ngoài.
NVD lookup tắt mặc định (`V2A_ENABLE_NVD_LOOKUP` chỉ bật khi đặt tường minh).

GUI chạy mặc định ở **reference/demo mode**: không dò tìm, không nạp và không chạy
checkpoint T5 nào. Muốn bật generation phải cấu hình tường minh:

```powershell
python gui/app.py --checkpoint <duong_dan_checkpoint>
# hoặc đặt biến môi trường V2A_GUI_CHECKPOINT trỏ tới thư mục checkpoint
```

Nếu checkpoint tường minh bị thiếu/hỏng, GUI hiển thị trạng thái generation
`unavailable` kèm lý do thay vì tự nạp model khác. Không có checkpoint mặc định nào
được tự động sử dụng.

## 2. Chức năng hiện tại

- Form nhận CVE ID hoặc mô tả tự do; giữ lại input sau mỗi lần submit (kể cả khi lỗi).
- Nút ví dụ chỉ dùng **CVE thật trong local retrieval benchmark** (snapshot), không dùng CVE giả.
- Kết quả gồm:
  - CVE information (hoặc cảnh báo `USER-PROVIDED DESCRIPTION (unverified)` cho description-only);
  - badge phân biệt `SAMPLE / FAKE DATA`, `LOCAL BENCHMARK RECORD` (snapshot, không phải
    live NVD verification), `NVD API RECORD` và `UNVERIFIED DESCRIPTION`;
  - Weakness mapping (CWE lấy từ record nguồn, nếu có);
  - CAPEC mapping qua Shared CAPEC Service: status, ranking method thực tế, candidate count,
    source provenance, warnings, limitations, danh sách candidate kèm rank/score/explanation
    và đánh dấu direct relationship evidence hay ranked prediction;
  - hai nhánh ExploitDB độc lập: direct CVE metadata match và Word2Vec semantic candidates,
    mỗi nhánh có badge/trạng thái riêng (`MATCHED`, `NO_MATCH`, `NOT_APPLICABLE`,
    `METADATA_UNAVAILABLE`, `MODEL_UNAVAILABLE`, `CAPEC_UNAVAILABLE`, `DATA_ERROR`,
    `NO_CANDIDATE_ABOVE_THRESHOLD`, `AVAILABLE`), không gộp điểm tin cậy;
  - Generation (T5) status tách biệt; reference flow CAPEC chỉ hiển thị khi có CAPEC được chọn.
- API JSON: `GET /api/analyze?cve_id=...&description=...`; health: `GET /health`.
- `/health` báo thêm `exploitdb_direct`, `exploitdb_semantic`, `generator` (mode) và
  `generator_available`.

Score hiển thị là **similarity/ranking score, không phải xác suất hay confidence**.
Không có threshold mới nào được tự đặt trong GUI.

## 3. Dataset hiện tại trong checkout

| Thành phần | Trạng thái trong checkout này |
|---|---|
| `data/processed/reproduction/cves.jsonl` | Demo fixture 3 CVE giả (`CVE-2024-0001..0003`, description bắt đầu `SAMPLE (fake)`) |
| `data/processed/reproduction/capec.json` | 615 CAPEC canonical records |
| `capec_selection/capec_predictions_word2vec_all.jsonl` | Không có trong checkout → `predictions=0` |
| `flow_dataset_stage2/technique_exploit_map.jsonl` | Không có trong checkout → `technique_mappings=0` |
| `evaluation/datasets/retrieval_benchmark.json` | 9 CVE thật (snapshot 2026-10-27), là nguồn CVE thật duy nhất trong local lookup |
| Full 114.560-CVE reproduction dataset | **External/unbundled** — không có sẵn trong clean checkout |
| ExploitDB metadata/mapping | `data/external/**`, `data/processed/**` bị git-ignore; nếu chưa ingest sẽ báo `METADATA_UNAVAILABLE` / `MODEL_UNAVAILABLE` |

Ví dụ `/health` trong checkout hiện tại: `"cves":3, "capecs":615, "predictions":0,
"technique_mappings":0`.

## 4. An toàn và provenance

- Read-only: không có endpoint chạy lệnh, không tải, không thực thi exploit/PoC. Từ bản cập nhật demo workspace, GUI sinh thêm PoC draft và exploit code reference dạng template tĩnh `NOT_EXECUTED`/`STATIC_ONLY` cho CVE nhập vào (kể cả ngoài lab), không chạy chúng; với CVE ngoài `CVE-2021-41773`, workflow là reference 4 bước `DEMO_FALLBACK`.
- Mẫu mặc định là `demo_t8_test.json` với ba CVE test T8 đã xác minh (`CVE-2000-1205`, `CVE-1999-0022`, `CVE-2002-2305`); artifact tương ứng nằm trong `artifacts/test-poc-demo/`. File `demo_seed45_test.json` cũ (seed 45 chưa xác minh, thuộc train T8) không còn được GUI nạp mặc định.
- **Không render raw PoC source code** trong HTML. Nếu artifact stage-2 có
  `exploit_code_snippet`, GUI chỉ hiển thị metadata của reference (ExploitDB ID, technique,
  link nguồn, ghi chú "raw snippet withheld") và không đưa snippet vào HTML.
  (API JSON nội bộ vẫn có thể mang trường snippet từ artifact để kiểm toán provenance;
  dữ liệu gốc không bị xóa.)
- Bind `127.0.0.1`; không public ra mạng; NVD tắt mặc định.
- CAPEC là dự đoán gián đoạn/description-similarity, không phải ground truth CVE→CAPEC.
- ExploitDB direct chỉ là exact metadata match trong `codes`; semantic là candidate tương
  đồng từ precomputed lookup (không inference per request, model hash không lưu), không
  phải bằng chứng exploit hoạt động; `is_verified_exploit=false`.
- UI có loading indicator, chặn submit trùng, timeout phía client (mặc định 120 s) kèm
  hướng dẫn retry, và giữ nguyên input khi request lỗi/timed out.

## 5. Giới hạn

- Chưa kiểm chứng bằng trình duyệt thật/Playwright, screen reader hay thiết bị thật;
  các kiểm tra UI là test client/static trong pytest.
- Chưa chạy T5 inference thật hay nạp checkpoint thật; nhánh T5 chỉ được kiểm tra bằng
  generator giả/spy.
- Ranking policy (chọn ranking method chính thức) vẫn `UNDECIDED`; điểm giữa các method
  khác nhau không so sánh như xác suất.
- Không được mô tả GUI là "tự động khai thác" hay kết quả đã được lab xác thực.
