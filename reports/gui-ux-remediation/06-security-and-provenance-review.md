# 06 — Security & Provenance Review (Phase D.1)

Phạm vi: các thay đổi GUI-only của Phase D.1. Không review lại toàn bộ hệ thống; không chạy
exploit/PoC, Docker, T5, mạng ngoài hay child process.

## 1. Bảo toàn dữ liệu / thay đổi backend

- Không sửa Shared CAPEC Service, relationship provider, candidate generator, ranking strategies,
  FastAPI routes, core CVE resolver, pipeline, dataset, benchmark labels, checkpoint.
- Không `git reset/clean/stash/checkout/restore`; không xóa untracked; không ghi đè thay đổi C.4.1;
  không sửa report C.2/C.3/C.4/C.4.1/D.0; không commit/push.
- `DEFAULT_T5_CHECKPOINT` và model weights trên đĩa **không bị xóa/di chuyển/đọc weights**.
- Artifact ExploitDB/reproduction chỉ đọc; dữ liệu gốc (bao gồm snippet trong artifact) không bị xóa.
- Baseline hash 734 file: `reports/gui-ux-remediation/preflight-baseline.json`.

## 2. T5 / mạng / process isolation

| Kiểm tra | Kết quả |
|---|---|
| Reference/demo mode không import `vuln2action.generation.t5` | Pass — `builtins.__import__` spy ghi 0 lần; `T5Generator` giả raise nếu construct |
| Reference/demo mode không construct generator | Pass — `constructed == []`; `/health` `reference_only` |
| `DEFAULT_T5_CHECKPOINT` tồn tại trên đĩa nhưng không được dùng | Pass — test trỏ default path vào tmp checkpoint, vẫn reference-only |
| Explicit checkpoint mới construct (spy) | Pass — `enabled_explicit`, đúng 1 construct, không load weights thật |
| Missing explicit checkpoint không fallback | Pass — `unavailable_checkpoint`, không construct default |
| `enable_generation=False` tắt tuyệt đối | Pass — `disabled`, không construct |
| Không network/child process trong test | Test dùng Flask test client + mock/spy; không gọi NVD; không subprocess |
| Không T5 inference/loading thật | Không chạy; chỉ spy/module giả |

`gui/static/app.js` chỉ `fetch(form.action)` same-origin (form action do Flask `url_for` sinh), không
gọi URL ngoài. Template chỉ có link stylesheet/script local và link `source_url` từ artifact
(`rel="noopener noreferrer"`), không tự tải.

## 3. XSS / output encoding

- Không có `|safe`, `Markup`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write` trong
  template/JS/app.py (grep 0 match).
- Jinja autoescape bật mặc định; CVE ID, description người dùng, message backend, candidate
  description/explanation, source_url đều render qua `{{ }}` (escaped).
- `app.js` cập nhật text bằng `textContent`; thay DOM bằng `DOMParser` + `replaceWith`, không chèn
  HTML từ input người dùng.
- Nút ví dụ dùng `data-fill-value` do server sinh từ benchmark CVE ID (không phải input người dùng);
  click handler set `input.value` bằng DOM, không eval.

## 4. Provenance trung thực

- **Record provenance** phân biệt: `SAMPLE / FAKE DATA`, `LOCAL BENCHMARK RECORD` (snapshot, không
  phải live NVD), `NVD API RECORD` (live), `UNVERIFIED DESCRIPTION` (không có CVE record).
- **Description-only**: hiển thị `DESCRIPTION_ONLY`/`user_input`, warning “unverified user input”,
  không sinh CVE ID giả, không claim CWE/NVD.
- **CAPEC**: direct relationship vs ranked prediction lấy từ `is_direct_relationship`; score ghi
  “similarity/ranking score, not a probability or confidence”; `source_provenance`, `warnings`,
  `limitations` hiển thị; `SOURCE_UNAVAILABLE`/`MAPPING_UNAVAILABLE` không thành success; ranking
  policy UNDECIDED không bị GUI tự chọn.
- **ExploitDB**: direct chỉ là exact metadata match (`is_verified_exploit=false`, không kết luận
  exploitability/version compatibility); semantic chỉ là precomputed similarity candidates
  (`model_inference_per_request=false`, model hash `UNAVAILABLE_MODEL_WEIGHTS_NOT_RETAINED`), không
  phải verified exploit. Hai nhánh độc lập, không gộp score.
- **Generation**: trạng thái `unavailable/disabled/failed` hiển thị rõ; reference flow ghi “CAPEC
  catalog, not generated”; generated flow (nếu explicit T5) ghi “observed model output, not
  validated”.
- **Raw PoC**: không render snippet trong HTML; chỉ metadata + source link + “raw snippet withheld”;
  API nội bộ vẫn giữ snippet/hash để kiểm toán (không thực thi, không xóa dữ liệu).

## 5. Rủi ro còn lại / giới hạn

1. **API JSON nội bộ** (`/api/analyze`, `reference_flow`, `exploit_code_evidence`) vẫn có thể chứa
   `snippet` từ artifact local. Đây là dữ liệu provenance/audit, không render HTML và không thực thi;
   GUI bind `127.0.0.1`. Nếu cần chính sách “no snippet anywhere”, phải thay đổi API/artifact policy ở
   phase riêng.
2. `source_url` hiển thị thành link từ artifact local; GUI không kiểm tra scheme/allowlist. Link có
   `rel="noopener noreferrer"` và không tự fetch; nếu artifact không tin cậy, cần validate URL ở
   backend/ingest (ngoài D.1).
3. Client-side timeout/duplicate guard chưa được diễn tập trong browser thật; server vẫn có thể tiếp
   tục xử lý sau khi client abort. UI nói rõ điều này trong thông điệp timeout.
4. Accessibility/responsive mới được kiểm tra source/static; chưa screen-reader/browser test.
5. Ranking policy vẫn UNDECIDED; không có đánh giá chất lượng ranking trong D.1.
6. Full repository test suite, deployed server, real T5, Docker, NVD live, exploit/PoC chưa chạy.

## 6. Kết luận

**PASS cho phạm vi D.1.** Không phát hiện đường thực thi exploit, không có network/process/T5 ngoài
ý muốn, output người dùng được escape, provenance được phân biệt trung thực, không có fallback nào
được trình bày như model inference hay ground truth. Các rủi ro còn lại đã ghi rõ và không bị che
bằng GUI/CSS.
