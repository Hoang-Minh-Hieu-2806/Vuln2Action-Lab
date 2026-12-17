# 09 — Regression Audit (Phase D.1)

## 1. HEAD drift bên ngoài session (phát hiện qua đối chiếu baseline)

| Mục | Giá trị |
|---|---|
| HEAD tại preflight (14:08:01) | `407dc05f692b990e7067f94cdfd6cfe00050ae36` |
| HEAD hiện tại | `74d7dffe1cf9c33ef7490e990d95e75ae6ab526e` |
| Message | `Close shared CAPEC service validation` |
| Author / committer | `minhiwu_286 <hieuacong555@gmail.com>` |
| Thời điểm | `2026-12-17 14:13:49 +07:00` |
| Parent | `407dc05…` |

Session D.1 **không** chạy `git add`, `git commit`, `git push` hay bất kỳ lệnh Git ghi nào; chỉ
chạy `git status/diff/log/show/ls-files/check-ignore/rev-parse` (read-only). Commit xuất hiện từ một
tiến trình khác trên máy (cùng lúc D.1 đang sửa `gui/app.py`), gom:
- C.4.1: `api/main.py`, `api/routes/analysis.py`, `src/vuln2action/connectors/cve_resolution.py`,
  `src/vuln2action/mapping/shared_capec.py`, `src/vuln2action/pipeline/analyze.py`,
  `reports/capec-shared-service/**`
- **Sweep nhầm** `gui/app.py` (+409 dòng) đang là working-tree D.1: `git status` hiện không còn
  `M gui/app.py`, và `git show 74d7dff -- gui/app.py` có mặt.
- Không bao gồm các file D.1 khác (`gui/templates/index.html`, `gui/static/style.css`,
  `gui/static/app.js`, `tests/unit/test_gui.py`, `tests/unit/test_exploitdb_gui_integration.py`,
  `tests/unit/test_gui_remediation.py`, `docs/gui-report-vi.md`, `README.md`,
  `reports/gui-ux-remediation/`).

Xử lý: **không** reset/revert/amend/force (bị cấm và sẽ phá C.4.1); giữ commit như hiện trạng, ghi
rõ để chủ repo quyết định. Hệ quả: `gui/app.py` phiên bản đã test (330 passed) hiện là nội dung
trong HEAD, các file D.1 còn lại là working-tree changes/untracked.

Ngoài ra commit xóa/xử lý 13 file output tạm trong `reports/capec-shared-service/` không được
commit (`c41-final-matrix.*`, `c41-initial-tests.txt`, `c41-probe-tests.txt`,
`c41-regression*.{txt,xml}`, `c41-remediation-tests.txt`, `c41-targeted.*`,
`c41-verified-targeted.*`), và cập nhật `18-phase-c4-closure.md`, `c41-verify-manifest.py`,
`c41-manifest-verification.txt`, `manifest.json`. Session D.1 không tạo/xóa/sửa các file đó.

## 2. So sánh working tree hiện tại với baseline 734 file

Script SHA-256 theo `preflight-baseline.json`:

- **Khớp nguyên vẹn:** 710 file (mọi file `src/**`, `api/**`, `evaluation/**`, `data/**`,
  `tests/fixtures/**`, `scripts/**`, `reports/gui-ux-audit/**`, báo cáo C.4 khác, `pyproject.toml`).
- **Thay đổi do Phase D.1 (7 file có hash trong baseline):**
  `README.md`, `docs/gui-report-vi.md`, `gui/app.py`, `gui/static/style.css`,
  `gui/templates/index.html`, `tests/unit/test_gui.py`, `tests/unit/test_exploitdb_gui_integration.py`.
- **Thay đổi bởi commit ngoài (4 file):** `reports/capec-shared-service/18-phase-c4-closure.md`,
  `c41-manifest-verification.txt`, `c41-verify-manifest.py`, `manifest.json`.
- **Không còn trên đĩa (13 file):** output tạm `c41-*` nêu trên (commit ngoài không thêm vào Git).
- **File D.1 mới (không có trong baseline):** `gui/static/app.js`,
  `tests/unit/test_gui_remediation.py`, `reports/gui-ux-remediation/**`.

Kiểm tra bổ sung (thực hiện lúc ~14:27, trước lượt format bên ngoài ở §7):

```powershell
git diff --name-only HEAD -- src api evaluation data tests/fixtures scripts
# (rỗng)
```

⇒ Tại thời điểm kiểm tra, không có thay đổi working-tree nào trên backend source, dataset,
benchmark, checkpoint, fixture. Các thay đổi backend hiện diện trong HEAD là của C.4.1 (đã có hash
baseline khớp từng byte).

### 2.1 Cập nhật sau lượt format bên ngoài (~14:34)

So sánh lại baseline: **27 file khác hash** = 7 file D.1 + 4 file `reports/capec-shared-service/**`
(commit ngoài) + **16 file Python backend/test bị `ruff format` bởi tiến trình Codex bên ngoài**
(xem §7). Các file đó chỉ đổi định dạng (bỏ BOM UTF-8, gộp/tách dòng), không đổi logic; D.1 không
sửa các file này và không chạy format.

## 3. Regression theo subsystem (kết quả D.1: 330 passed)

| Subsystem | Test file | Số test | Kết quả |
|---|---|---|---|
| GUI remediation mới | `test_gui_remediation.py` | 20 | pass |
| GUI unit cũ | `test_gui.py` | 22 | pass |
| GUI fixture / clean checkout | `test_gui_fixture.py`, `test_gui_fresh_clone.py` | 1 + 1 | pass |
| ExploitDB × GUI / API / code / integration | `test_exploitdb_gui_integration.py`, `test_exploitdb_api.py`, `test_exploitdb_code.py`, `test_exploitdb_integration.py` | 6+6+4+24 | pass |
| Shared CAPEC service + contract C.4.1 | `test_shared_capec_service.py`, `test_capec_shared_api_contract.py` | 9 + 100 | pass |
| CAPEC closure / data integrity / legacy frozen | `test_capec_closure.py`, `test_capec_data_integrity.py`, `test_capec_legacy_frozen.py` | 33+8+84 | pass |
| CVE resolution core / API | `test_cve_resolution.py`, `test_cve_resolution_api.py` | 7 + 5 | pass |
| **Tổng** | 15 file | **330** | **pass** |

- 0 failed, 0 error, 0 skipped, 0 deselected (73.17 s).
- Không test nào cần network/Docker/T5 thật: xem `08-test-results.md`.
- `test_capec_legacy_frozen.py` (84) chứng minh legacy ranker/API contract không đổi trong D.1;
  `test_capec_shared_api_contract.py` (100 case) chứng minh C.4.1 matrix Flask↔FastAPI vẫn xanh;
  `test_exploitdb_*` chứng minh hai nhánh ExploitDB và raw API payload không bị ảnh hưởng bởi
  thay đổi presentation.

## 4. Thay đổi test cũ

Chỉ 2 test cũ đổi assertion vì chúng khẳng định hành vi **ngược** với quyết định D.1 (xem
`08-test-results.md` §6). Không test nào khác bị sửa, không skip, không xóa test.

## 5. Điểm cần chủ repo lưu ý

1. Commit `74d7dff` trộn C.4.1 với `gui/app.py` D.1; nếu muốn lịch sử sạch, chủ repo có thể tự
   tách commit (D.1 không tự làm).
2. 13 file output tạm `c41-*` trước đây có trong baseline nhưng không còn trên đĩa; nếu cần lưu
   vết, lấy từ transcript/report `18-phase-c4-closure.md`.
3. Không có thay đổi nào trên báo cáo D.0 (`reports/gui-ux-audit/`) hay các báo cáo C.4.1 khác
   ngoài 4 file nêu ở §1.

## 6. Kết luận

**PASS cho regression trong scope D.1.** Backend/dataset/benchmark/checkpoint không bị D.1 chạm
tới; toàn bộ 330 test liên quan xanh; sai lệch ngoài scope duy nhất được xác định là commit ngoài
`74d7dff` và đã được ghi nhận công khai.

## 7. Diễn biến bên ngoài thứ hai (14:29:39 – 14:32:37, Codex PID 10096 đang chạy)

Sau khi D.1 hoàn tất test lần đầu, tiến trình Codex khác (PID 10096, bắt đầu 14:03:23) đã:

- Chạy formatter/linter (`ruff format`/`ruff check`, tạo `.ruff_cache`) trên 18 file Python lúc
  14:29:39 và `git add` chúng (index cập nhật 14:30:19), rồi format thêm
  `tests/unit/test_gui_remediation.py` lúc 14:31:23.
  - 16 file ngoài D.1: `api/main.py`, `api/routes/analysis.py`,
    `scripts/build_exploitdb_mappings.py`, 6 file `src/vuln2action/**`, 7 file test
    (capec/cve/exploitdb).
  - 2 file test D.1: `tests/unit/test_gui.py`, `tests/unit/test_exploitdb_gui_integration.py`
    (+ `test_gui_remediation.py` untracked) — **chỉ đổi định dạng** (bỏ BOM UTF-8, wrap dòng).
- Sửa/stage tiếp `reports/capec-shared-service/18-phase-c4-closure.md` và
  `c41-verify-manifest.py` lúc 14:32:07–14:32:37.

Đánh giá: diff `-w` cho thấy chỉ thay đổi whitespace/BOM/line-wrap, không đổi logic. Không file
template/CSS/JS/docs/README nào của D.1 bị formatter chạm. D.1 **không** thực hiện các thao tác
trên.

Sau diễn biến này, D.1 chạy lại toàn bộ 15 file test trên cây đã format:

- **330 passed / 0 failed / 0 skipped / 0 deselected**, 72.07 s
  (`evidence/pytest-d1-scope-postformat.{txt,xml}`).
- `ruff check` trên 4 file Python D.1: pass.

Giới hạn: tiến trình Codex bên ngoài vẫn đang chạy tại thời điểm đóng báo cáo (14:33); trạng thái
working tree/index có thể tiếp tục thay đổi sau thời điểm này. Hash trong `manifest.json` chỉ khóa
deliverables `reports/gui-ux-remediation/**`, không khóa working tree.
