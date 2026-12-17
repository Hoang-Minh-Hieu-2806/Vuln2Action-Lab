# 09 — Final Audit

- **Ngày audit:** 2026-12-16 (19:00–19:10 local, UTC+7)
- **Verdict:** **COMPLETE** (read-only GUI/UX audit; có ghi chú `CONCURRENT_MODIFICATION` cho báo cáo Phase C.3 của Codex)
- **Branch / HEAD:** `feat/llm-judge-eval` / `5f9ce801d76a2c89623686b62252eaebef2112d0`

## 1. Kết quả tổng hợp

| Hạng mục | Số lượng |
|---|---:|
| Hạng mục chức năng đã kiểm tra | 29 |
| Findings Critical | 0 |
| Findings High | 2 (GUI-01, GUI-04) |
| Findings Medium | 4 (GUI-02, GUI-03, GUI-05, GUI-06) |
| Findings Low | 7 (GUI-07, GUI-08, GUI-09, GUI-10, GUI-11, GUI-12, GUI-13) |
| Tổng findings | 13 |
| Report files | 11 (`00`–`09` + `manifest.json`) |

## 2. Chức năng thực sự hoạt động (đã xác minh runtime read-only)

- Resolve CVE thật từ local retrieval benchmark (9 case): CVE-2021-44228, CVE-2017-5638, CVE-2014-6271, CVE-2022-22965… với provenance đầy đủ (status, source file, record id, snapshot 2026-10-27).
- Resolve sample CVE giả (CVE-2024-0001..3) từ reproduction fixture (description ghi `SAMPLE (fake)`).
- Error state: invalid format → `INVALID_CVE_ID` (422), unknown → `NOT_IN_LOCAL_DATASET` (404, NVD tắt mặc định), empty → `INSUFFICIENT_DESCRIPTION` (422); HTML error panel hiển thị `error_code` + message.
- CWE mapping (AVAILABLE) từ source-assigned CWE.
- CAPEC mapping indirect qua CWE→CAPEC bằng TF-IDF fallback (`indirect_cwe_to_capec_prediction`); description-only prediction; trạng thái `MAPPING_UNAVAILABLE` khi CWE không có edge (CVE-2017-5638).
- ExploitDB direct: `MATCHED` (CVE-2021-44228: 3; CVE-2014-6271: 23; CVE-2017-5638: 2), `NO_MATCH` (CVE-2022-22965), `METADATA_UNAVAILABLE` khi thiếu file; hash status từ manifest.
- ExploitDB semantic: `AVAILABLE` precomputed lookup (CVE-2021-44228: 18; CVE-2014-6271: 24), `CAPEC_UNAVAILABLE` khi có CAPEC unavailable/không technique, `MODEL_UNAVAILABLE` khi thiếu artifact; hiển thị trung thực model hash unavailable, transductive corpus, provisional threshold, không inference mỗi request.
- Reference flow 3 phase từ CAPEC catalog (CAPEC-136, CAPEC-88…) với cảnh báo "CAPEC catalog, not generated".
- Generation status `unavailable (unavailable)` khi không có generator (test client với checkpoint thiếu).
- `/api/analyze`, `/health`, Jinja2 autoescape (không có `|safe`; test hiện có xác nhận escaped snippet).

## 3. Chức năng mock / fallback / unverified

- **Mock/placeholder:** Không có mock workflow execution trong GUI; GUI read-only, không có endpoint thực thi exploit.
- **Fallback:** CAPEC dùng TF-IDF fallback do thiếu file predictions Word2Vec (`/health` `predictions=0`); technique→exploit map thiếu (`technique_mappings=0`) nên reference flow không có exploit_id/snippet.
- **Unverified trong audit:** T5 generation success/failure runtime (không chạy inference nặng; checkpoint mặc định tồn tại nên server live có thể lazy-load T5 ở request đầu — GUI-04); NVD timeout/offline path (chỉ đọc code + unit test hiện có); DATA_ERROR corrupt artifact (chỉ đọc code); FastAPI routes (chỉ kiểm kê static, GUI không dùng).
- **Dormant/conditional:** Hiển thị PoC snippet (`exploit_code`) có code + unit test nhưng không xảy ra trong checkout hiện tại do thiếu `technique_exploit_map.jsonl` (GUI-06); nhánh precomputed Word2Vec CAPEC prediction không xảy ra do thiếu predictions file (GUI-11).

## 4. Vấn đề ảnh hưởng trực tiếp đến demo

1. **GUI-01 (High):** nhãn tĩnh "DIRECT CVE MATCH"/"WORD2VEC SEMANTIC CANDIDATE" xuất hiện cả khi NO_MATCH/METADATA_UNAVAILABLE/MODEL_UNAVAILABLE/INVALID_CVE → dễ bị hiểu sai ngay trong lúc demo `CVE-2022-22965`.
2. **GUI-04 (High):** chạy mặc định `python gui/app.py` sẽ tự wiring T5 checkpoint mặc định (tồn tại local) và lazy-load ~0,9 GB weights đồng bộ trong request analyze đầu tiên, không có loading/timeout; help text và docs nói ngược lại. Workaround: chạy `--checkpoint .\missing-checkpoint`.
3. **GUI-03 (Medium):** 2 nút ví dụ duy nhất trên form là CVE giả (CVE-2024-0001/0002); fake CVE không có badge riêng → rủi ro dùng fake làm ví dụ thay vì CVE thật.
4. **GUI-02 (Medium):** description-only hiển thị như "CVE information" và ẩn message "unverified user input".
5. **GUI-06 (Medium):** footer/README nói "no exploit source code" nhưng template có thể render PoC snippet nếu artifact technique map có mặt; `docs/gui-report-vi.md` mô tả dataset paper cũ (114.560 CVE…) không đúng runtime hiện tại.
6. **GUI-07 (Low) / GUI-10 (Low):** ký tự `?` sai và câu fallback mâu thuẫn khi không có CAPEC — dễ thấy khi trình chiếu.

## 5. Kịch bản demo đề xuất

Xem `07-demo-script.md` (6–7 phút, 6 bước):
1. Mở đầu bài toán + GUI read-only local.
2. `CVE-2021-44228` — real CVE từ retrieval benchmark RET-007, đầy đủ provenance, CAPEC-136 (TF-IDF prediction), ExploitDB direct MATCHED 3, semantic AVAILABLE 18 candidates.
3. `CVE-2017-5638` — CAPEC mapping unavailable (CWE-755), direct MATCHED 2, reference flow không có.
4. `CVE-2022-22965` — direct NO_MATCH (ghi chú lỗi nhãn GUI-01), semantic CAPEC_UNAVAILABLE.
5. `CVE-2099-12345` / `not-a-cve` — unknown & invalid state, NVD disabled.
6. Generation unavailable + giới hạn/provenance recap (precomputed lookup, không model weights, chưa lab-validated, không execute exploit, không dùng fake CVE làm ví dụ thực).

Không sử dụng sample CVE giả làm ví dụ CVE thực; không thực thi exploit/PoC.

## 6. Repository integrity (đối chiếu 19:01 → 19:09)

- **Chỉ thư mục mới được tạo bởi audit:** `reports/gui-ux-audit/`.
- **Không runtime source / template / CSS / API / tests / dataset / benchmark / checkpoint nào bị sửa bởi audit:** `git status --short` không xuất hiện thêm bất kỳ đường dẫn nào ngoài `?? reports/gui-ux-audit/`.
- **SHA-256 snapshot trước–sau** (24 đường dẫn tracked-modified/untracked hiện có):
  - 23/24 đường dẫn **IDENTICAL** (bao gồm `README.md`, `api/*`, `gui/app.py`, `gui/templates/index.html`, `src/vuln2action/**`, `tests/**`, `reports/capec-evaluation/`, `reports/exploitdb-integration/`, `reports/real-cve-demo/`, `scripts/build_exploitdb_mappings.py`).
  - `reports/capec-ranking-evaluation/` **CHANGED** (31 file trước và sau; nội dung thay đổi) — **CONCURRENT_MODIFICATION** do Codex PID 9808 đang actively chạy Phase C.3 (log ghi tới 19:06:57, CPU tiếp tục tăng). Audit này **không ghi vào thư mục đó**; không thể chứng minh thư mục C.3 bất biến trong lúc Codex hoạt động → **không tuyên bố PASS bất biến cho C.3**, chỉ tuyên bố không có thay đổi do audit gây ra.
- **`git diff --check`:** exit 0, không whitespace error.
- **Test client:** chạy in-process với `PYTHONDONTWRITEBYTECODE=1`, không ghi file; không chạy `pytest`, không tạo cache/test artifact.
- **Không chạm** `data/external/**`, `data/processed/**`, `evaluation/**`, `models/**`, checkpoint T5; không gọi T5 inference.

## 7. Những việc không thực hiện

- Không sửa source/runtime/template/CSS/dataset/checkpoint/benchmark/báo cáo C.2/C.3.
- Không chạy `pytest`, không chạy `ruff`, không chạy formatter (tránh ghi đè source/cache).
- Không chạy Docker, không chạy exploit/PoC, không download dữ liệu, không gọi NVD API.
- Không chạy T5 inference (không bấm `/api/analyze` trên server sống; không đo latency thực tế của GUI-04).
- Không chạy FastAPI server (chỉ đọc source FastAPI routes).
- Không chạy trình duyệt/Playwright để kiểm chứng responsive/accessibility thực tế (chỉ static review cho GUI-08, GUI-13).
- Không kích hoạt các nhánh lỗi cần tạo artifact hỏng (`DATA_ERROR`) hoặc artifact predictions/technique map (không có sẵn, không tạo trong audit read-only).

## 8. Deliverables

- `reports/gui-ux-audit/00-preflight.md`
- `reports/gui-ux-audit/01-gui-architecture.md`
- `reports/gui-ux-audit/02-feature-inventory.md`
- `reports/gui-ux-audit/03-backend-frontend-consistency.md`
- `reports/gui-ux-audit/04-error-and-empty-state-audit.md`
- `reports/gui-ux-audit/05-data-provenance-presentation-audit.md`
- `reports/gui-ux-audit/06-ux-findings.md`
- `reports/gui-ux-audit/07-demo-script.md`
- `reports/gui-ux-audit/08-prioritized-recommendations.md`
- `reports/gui-ux-audit/09-final-audit.md`
- `reports/gui-ux-audit/manifest.json`

## 9. Kết luận

Audit read-only hoàn tất **COMPLETE**. GUI hiện có các chức năng chính hoạt động được với dữ liệu local (resolve CVE thật/fake, error states, CWE/CAPEC TF-IDF prediction, ExploitDB direct/semantic với provenance chi tiết, reference flow read-only) và trung thực về giới hạn chưa verified. Tuy nhiên còn **2 finding High** (nhãn ExploitDB sai trạng thái; T5 mặc định lazy-load đồng bộ không loading state/help sai) và **4 Medium** cần xử lý/workaround trước demo theo `08-prioritized-recommendations.md`.
