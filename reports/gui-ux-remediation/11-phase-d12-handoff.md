# 11 — Phase D.1.2 Handoff Audit (Post-`21c135e` Regression & Repository Handoff)

Thời điểm thực hiện: `2026-12-17 15:11–15:20 (+07)` · Branch: `main` · HEAD tại handoff:
`21c135e7aa23a921cffc885806196763c3fb656b` (parent `74d7dffe1cf9c33ef7490e990d95e75ae6ab526e`).

Báo cáo này là **additive**. Không sửa/xóa báo cáo cũ, không sửa backend, không commit/push,
không reset/clean/stash/checkout/rebase/amend. Báo cáo ghi nhận trạng thái thực tế tại thời điểm trên;
manifest được cập nhật additive sau khi báo cáo này và evidence mới được ghi xong.

## 1. Verdict

**PARTIAL_HANDOFF**

- Regression trên HEAD hiện tại (`21c135e`): **389 passed / 0 failed / 0 skipped / 0 deselected**,
  exit code `0`, `78.31 s` (20 file; bằng chứng mới `evidence/pytest-d12-handoff.txt/.xml`).
- Commit `21c135e` đã được review: thay đổi semantic duy nhất trong product code là
  `src/vuln2action/pipeline/analyze.py:77` (candidate pool); 17 file Python còn lại format-only
  (AST-same); phần còn lại là report C.4.1/helper verify.
- D.1 source/tests/reports được bảo toàn; D.0/C.3/C.4.1 report lịch sử không bị sửa; không có
  Git operation phá hủy nào được thực hiện.
- Lý do **chưa** `COMPLETE_HANDOFF`:
  1. Tiến trình Codex PID `10096` **vẫn còn sống** (dù session đã `task_complete` từ 14:44:12 và
     không có ghi repo nào ngoài các file additive của phase này). Chưa đạt điều kiện “không còn
     process có khả năng ghi repository” theo nghĩa tuyệt đối.
  2. Phát hiện 2 edge-case backend nhỏ trong thay đổi của `21c135e` (mục 4.4) chưa được sửa vì
     ngoài scope D.1.2; cần phase riêng nếu muốn siết contract.
  3. Thay đổi D.1 vẫn ở trạng thái chưa commit (6 tracked modified + untracked) — theo đúng yêu
     cầu “không commit” của phase này; chủ repo cần quyết định commit/PR tiếp theo.
  4. Chưa `git fetch`, chưa kiểm chứng GitHub Actions/remote thật.

Không chọn `BLOCKED_BY_ACTIVE_PROCESS` vì trong cửa sổ kiểm tra (15:11–15:20): PID `10096`
sống nhưng CPU gần như không tăng, session `rollout-…13-30-18…jsonl` dừng ở `task_complete`
lúc `14:44:12`, không có file repo nào bị ghi sau `14:41:04` trước khi phase này tạo evidence
additive; repository ổn định để chạy test. Không chọn `BLOCKED_BY_REGRESSION` vì 0 test fail.
Không chọn `GIT_STATE_UNSAFE` / `SCOPE_VIOLATION` (không có staged, deleted, rewrite; không sửa backend).

## 2. Process status

| PID | Process | Command / parent | Start | Trạng thái |
|---|---|---|---|---|
| 10096 | `codex.exe` | `…\@openai\codex-win32-x64\vendor\x86_64-pc-windows-msvc\bin\codex.exe .`; parent 22820 | 14:03:23 | **Còn sống**; CPU ~36.5–36.8 s (tăng rất nhỏ giữa các lần đo), session `rollout-2026-12-17T13-30-18-01a282b1-…jsonl` mtime `14:44:12`, event cuối `task_complete`. Không có ghi repo từ 14:41:04. Rủi ro còn lại: nếu bị nhập prompt mới có thể ghi tiếp. |
| 22820 | `node.exe` | `node …\@openai\codex\bin\codex.js .`; parent 22492 | 14:03:22 | Wrapper Codex, còn sống. |
| 22492 | `cmd.exe` | `C:\WINDOWS\System32\cmd.exe`; parent 22400 | 14:01:39 | Wrapper shell Codex, còn sống. |
| 20872 | `opencode.exe` | `…\@opencode\cli\bin\opencode.exe .`; parent 21080 | 14:04:50 | Harness audit hiện tại. |
| 15220 | `opencode.exe` | `…\opencode.exe serve --service`; parent 20872 | 14:05:04 | Service của harness audit. |

- Session `rollout-2026-12-17T14-03-27-…jsonl` đã `task_complete` từ 14:03:37, tĩnh.
- Không kill process nào. Không phát hiện ghi đồng thời vào repo trong lúc test; trạng thái
  HEAD/status giữ nguyên trước và sau test (ngoài các file evidence/report additive của phase này).
- Không chạy Docker, T5 thật, NVD live, network, training, benchmark nặng, exploit/PoC.

## 3. Git state

| Mục | Giá trị |
|---|---|
| Branch | `main` (tracking `origin/main` local ref) |
| HEAD | `21c135e7aa23a921cffc885806196763c3fb656b` |
| Parent | `74d7dffe1cf9c33ef7490e990d95e75ae6ab526e` |
| Parent của `74d7dff` | `407dc05f692b990e7067f94cdfd6cfe00050ae36` |
| `origin/main` tracking ref | `21c135e…` (ahead/behind `0/0`); **chưa fetch**, không xác minh remote thật |
| Staged | Không có (`git diff --cached --stat` rỗng) |
| Unstaged modified | 6 file: `README.md`, `docs/gui-report-vi.md`, `gui/static/style.css`, `gui/templates/index.html`, `tests/unit/test_exploitdb_gui_integration.py`, `tests/unit/test_gui.py` (392 insertions / 143 deletions) |
| Untracked trước handoff | 42 file (gồm `gui/static/app.js`, `tests/unit/test_gui_remediation.py`, `reports/gui-ux-remediation/**`, `reports/gui-ux-audit/**`, `reports/capec-ranking-evaluation/results*`) |
| Untracked sau handoff | 42 + 5 file additive của D.1.2 (4 evidence + báo cáo này) = 47 file |
| Deleted | Không có |
| Stash | 1 stash cũ: `stash@{0}: On dev: codex preserve local gitignore before dev merges` |

Không chạy lệnh Git ghi (`add/commit/reset/restore/clean/stash/checkout/switch/rebase/amend`).

## 4. Commit `21c135e` review

### 4.1 Metadata

- Full hash: `21c135e7aa23a921cffc885806196763c3fb656b`
- Author/Committer: `minhiwu_286 <hieuacong555@gmail.com>`, `2026-12-17 14:40:47 +07:00`
- Message: `Fix main CI formatting and candidate pool regression`
- 23 file changed, 570 insertions(+), 272 deletions(-). Gồm 18 file Python (product + tests), 5 file
  `reports/capec-shared-service/` (closure, final checks, verification, verify helper, manifest).

### 4.2 Phân loại thay đổi

| Nhóm | File | Kết luận kiểm chứng |
|---|---|---|
| Semantic product change | `src/vuln2action/pipeline/analyze.py` | **1 thay đổi hành vi**: `candidates=` đổi từ ranked list `[row["capec_id"] for row in selection.results]` sang `active_service.fastapi_index.candidates_for_cwes(cve.cwe)`. |
| Format-only product/test Python | 16 file còn lại trong `src/`, `api/`, `scripts/`, `tests/` | So khớp AST trước/sau: **ast-same** (chỉ whitespace/BOM/format Ruff 0.17.3). BOM bị bỏ ở `direct.py` và `test_exploitdb_integration.py`. |
| Report helper | `reports/capec-shared-service/c41-verify-manifest.py` | AST khác: đổi logic verify manifest (hash từ Git index thay vì worktree) — chỉ là helper báo cáo C.4.1, không phải runtime. |
| Report artifacts | 4 file báo cáo/manifest/checks C.4.1 | Cập nhật additive/nội dung CI follow-up; không phải product code. |

### 4.3 Trả lời 10 câu hỏi về candidate pool

1. **Pool cũ (`selection.results`)**: danh sách CAPEC candidate đã **ranking** theo method hiện tại
   (score giảm dần, tie-break theo method), sau khi áp `status_policy` và normalize CWE; thứ tự
   phụ thuộc ranker, không phải pool ổn định độc lập method.
2. **Pool mới (`fastapi_index.candidates_for_cwes`)**: union các CAPEC có `Related_Weakness` tới
   các CWE dạng `CWE-\d+` trong canonical CAPEC index, **sort lexicographic** (method-independent).
3. **Hai tập có khác nhau không?** Với cấu hình mặc định `include_all` và CWE dạng `CWE-####`:
   cùng tập (đã kiểm tra các CVE mẫu `CVE-2021-44228`, `CVE-2017-5638`, `CVE-2014-6271`,
   `CVE-2022-22965`, `CVE-2024-0001..0003` và CWE-89/79/20/94/22). Khác tập ở edge case:
   `exclude_deprecated_obsolete` + `CWE-285` (pool có `CAPEC-5` bị selection loại); hoặc CWE
   không có prefix `CWE-` (ví dụ `"89"`): selection có 6 kết quả nhưng pool mới rỗng.
4. **Thứ tự có khác không?** Có. Cũ: thứ tự ranked (ví dụ CVE-2017-5638 cũ `CAPEC-231, 101, 63`;
   CVE-2024-0001/CWE-89 cũ `CAPEC-7, 66, 110`). Mới: sort lexicographic `CAPEC-108, 109, 110…`
   (ví dụ CVE-2017-5638 mới `CAPEC-10, 101, 104`). Thứ tự mới khôi phục semantics legacy
   `CapecMapping.candidates` của `map_cve_to_capec` (sort từ `CapecIndex.candidates_for_cwes`).
5. **Có chứa CAPEC không liên quan CWE không?** Không trong điều kiện mặc định: index được dựng từ
   `record.related_cwe_ids` (chỉ từ XML `Related_Weakness`). Ngoại lệ là CAPEC bị policy loại
   (vẫn liên quan CWE nhưng không còn trong `selection.results`) ở edge case câu 3.
6. **Khi CWE không có mapping**: `_resolve_capec_full` trả `None` sớm (`"no CAPEC candidates
   found…"` cho CWE-99999; `"no CWE assigned…"` cho CWE rỗng) trước khi gọi `candidates_for_cwes`;
   không tạo mapping/pool giả.
7. **Ranking method/score/selection behavior có đổi không?** Không. Diff `analyze.py` chỉ đổi dòng
   `candidates=` (và format); `select_for_cwes`, scoring, tie-break, `chosen`, `ranked`, `capec_id`,
   `score` giữ nguyên. `shared_capec.py` chỉ format (AST-same). `capec_selection` không đổi.
8. **Có vi phạm compatibility contract C.4.1 không?** Trong scope contract được test: không —
   100 test cross-API pass; selection payload/results/scores/source nhất quán. Tuy nhiên có 2
   edge-case lệch giữa `selection.results` và `mapping.candidates` (mục 4.4) — nên xử lý phase riêng.
9. **Flask và FastAPI có còn nhất quán không?** Có trong scope đã test: cùng dùng
   `SharedCapecService` selection; `capec_selection` giống nhau; 100 test contract Flask/FastAPI
   pass. `capec.candidates` mới chỉ lộ ở FastAPI (`capec_mapping.candidates`); Flask
   `/api/analyze` không có field `capec_mapping.candidates` (chỉ `shared_selection` + top-12
   `candidates` từ selection.results), nên không tạo lệch field chung.
10. **Commit có thực sự sửa regression mô tả không?** Có: trước đó nhánh TF-IDF đưa ranked order vào
    `CapecMapping.candidates`, còn Word2Vec legacy trả sorted pool — `test_capec_pipeline.py`
    (so sánh candidate pool giữa hai method) sẽ lệch thứ tự; sau commit cả hai cùng dùng sorted pool
    và test pass (7/7 trong lần chạy mới). Ngoài ra 17 file chỉ format, không thay đổi hành vi.

### 4.4 Findings đề xuất phase riêng (không sửa backend trong D.1.2)

- **F-1 (Low/Medium)** — `src/vuln2action/pipeline/analyze.py:77`: `fastapi_index.candidates_for_cwes`
  không áp `status_policy`. Với service `exclude_deprecated_obsolete`, `CWE-285` cho
  `selection.results` 16 item nhưng `mapping.candidates` 17 item (gồm `CAPEC-5` bị loại). Đề xuất:
  filter candidate pool theo policy hoặc lấy từ selection; thêm test `exclude_deprecated_obsolete`.
- **F-2 (Low)** — cùng dòng: `candidates_for_cwes` chỉ nhận CWE có prefix `CWE-` (regex
  `^CWE-\d+$`), trong khi `select_for_cwes` normalize cả `"89"`. `CveRecord` không validate format
  CWE; input `cwe=["89"]` → selection có kết quả nhưng `mapping.candidates == []` (6 item bị mất).
  Đề xuất normalize CWE trước khi gọi hoặc dùng danh sách CWE đã normalize; thêm test.
- **Test gap**: chưa có test ở `analyze.py` cho 2 trường hợp trên; `test_shared_capec_service.py`
  hiện chỉ test service-level.

## 5. D.1 changeset preservation

Phân loại (không xóa/di chuyển/sửa nội dung):

| Nhóm | File | Trạng thái kiểm chứng |
|---|---|---|
| D.1 source | `gui/app.py` (committed trong `74d7dff`, worktree = HEAD), `gui/templates/index.html` (M), `gui/static/style.css` (M), `gui/static/app.js` (untracked, 3882 bytes, sha256 `458af409…`) | Marker GUI-01…GUI-13 còn nguyên (provenance badges, `NOT_APPLICABLE` description-only, `raw snippet withheld by GUI policy`, `AbortController`/120s, skip-link/focus/responsive, withheld snippet). |
| D.1 tests | `tests/unit/test_gui.py` (M), `tests/unit/test_exploitdb_gui_integration.py` (M), `tests/unit/test_gui_remediation.py` (untracked, 20 `def test_`, sha256 `5cbc7178…`) | Files tồn tại; chạy pass trong lần regression mới (22 + 6 + 20 = 48 test D.1; thêm 2 file D.1 cũ `test_gui_fixture.py` 1 + `test_gui_fresh_clone.py` 1). |
| D.1 docs | `README.md` (M), `docs/gui-report-vi.md` (M) | Diff D.1 còn nguyên. |
| D.1 reports | `reports/gui-ux-remediation/` (00–10, `preflight-baseline.json`, `manifest.json`, 4 evidence cũ) | 17 file cũ tồn tại; manifest cũ 16/16 hash khớp; `manifest.json` mtime 14:41:04 (do tiến trình ngoài tạo lại trước phase này), `10-final-audit.md` mtime 14:40:50; không sửa nội dung các báo cáo cũ trong phase này. |
| D.0 historical | `reports/gui-ux-audit/` (11 file) | 10 report files trong `manifest.json` D.0 khớp 10/10 SHA-256; mtime không đổi. |
| C.3 historical evaluation | `reports/capec-ranking-evaluation/**` (report 08–11, scripts, results…) | Các file tracked sạch trong `git status`; mtime report lịch sử 2026-12-16; `results*/` untracked giữ nguyên. |
| C.4.1 reports | `reports/capec-shared-service/**` | Worktree sạch so với HEAD `21c135e`; không bị sửa bởi D.1.2. 13 file tạm `c41-*` vẫn missing như audit D.1.1 (không do D.1.2 xóa). |
| Khác/không rõ | `src/vuln2action_lab.egg-info/*` (ignored), cache | Không tính là D.1. |

Không phát hiện file D.1 nào bị ghi đè hoặc mất nội dung trong cửa sổ D.1.2.

## 6. Regression test results (HEAD `21c135e`, sau `21c135e`)

- **Command đầy đủ**:
  `C:\Program Files\Python313\python.exe -m pytest tests/unit/test_gui.py tests/unit/test_gui_remediation.py tests/unit/test_gui_fixture.py tests/unit/test_gui_fresh_clone.py tests/unit/test_exploitdb_gui_integration.py tests/unit/test_capec_closure.py tests/unit/test_capec_data_integrity.py tests/unit/test_capec_legacy_frozen.py tests/unit/test_capec_shared_api_contract.py tests/unit/test_shared_capec_service.py tests/unit/test_capec_mapping.py tests/integration/test_capec_pipeline.py tests/unit/test_evaluation_capec.py tests/unit/test_evaluation_capec_independent.py tests/unit/test_capec_benchmark_script.py tests/unit/test_cve_resolution.py tests/unit/test_cve_resolution_api.py tests/unit/test_exploitdb_api.py tests/unit/test_exploitdb_code.py tests/unit/test_exploitdb_integration.py -ra --junitxml=reports/gui-ux-remediation/evidence/pytest-d12-handoff.xml`
- **Kết quả**: `389 passed, 0 failed, 0 skipped, 0 deselected`; exit code `0`; pytest duration
  `78.31 s` (wall `79.69 s`); Python 3.13.2, pytest 9.1.1; JUnit parse 389 case / 0 failure /
  0 error / 0 skipped. Evidence: `evidence/pytest-d12-handoff.txt` (UTF-8) và `.xml`.
- **Không cộng trùng với evidence cũ**: 330 test cũ (15 file D.1, trước `21c135e`) là lịch sử;
  lần chạy mới dùng 20 file unique (15 file D.1 cũ + 5 file D.3 bổ sung = 389 test). Không lấy 330
  làm bằng chứng cho HEAD mới.

| Nhóm | File (số test pass) | Tổng |
|---|---|---|
| D1 — D.1 GUI | `test_gui.py` (22), `test_gui_remediation.py` (20), `test_exploitdb_gui_integration.py` (6), `test_gui_fixture.py` (1), `test_gui_fresh_clone.py` (1) | 50 |
| D2 — C.4.1 compatibility | `test_capec_closure.py` (33), `test_capec_data_integrity.py` (8), `test_capec_legacy_frozen.py` (84), `test_capec_shared_api_contract.py` (100), `test_shared_capec_service.py` (9) | 234 |
| D3 — Candidate pool/ranking | `test_capec_mapping.py` (15), `tests/integration/test_capec_pipeline.py` (7), `test_evaluation_capec.py` (10), `test_evaluation_capec_independent.py` (16), `test_capec_benchmark_script.py` (11) | 59 |
| D4 — CVE resolution/ExploitDB | `test_cve_resolution.py` (7), `test_cve_resolution_api.py` (5), `test_exploitdb_api.py` (6), `test_exploitdb_code.py` (4), `test_exploitdb_integration.py` (24) | 46 |
| **Tổng** | 20 file unique | **389** |

- **D5 tool checks**:
  - `ruff check` trên 25 file Python trong scope (GUI, backend `analyze.py`/`shared_capec.py`,
    `api/main.py`, `api/routes/analysis.py` và 20 test file): **exit 0**, “All checks passed!”
    (`evidence/ruff-d12-handoff.txt`). Không chạy `ruff format`.
  - `git --no-optional-locks diff --check`: **exit 0**; chỉ 3 cảnh báo LF→CRLF của Git cho
    `docs/gui-report-vi.md`, `gui/static/style.css`, `gui/templates/index.html`; không có whitespace
    error (`evidence/git-diff-check-d12-handoff.txt`). `git diff --cached --check` rỗng, exit 0.
- **Skipped**: không có test nào skipped/deselected. **Không chạy**: Docker, T5 checkpoint/load/
  inference thật, NVD live, network, training, full benchmark, exploit/PoC, browser/Playwright/
  screen-reader, full repository suite ngoài 20 file trên.

## 7. Manifest & evidence integrity

- Manifest cũ `reports/gui-ux-remediation/manifest.json` (generated_at `2026-12-17T07:41:04+00:00`,
  16 entry) được verify trước khi cập nhật: **16/16 SHA-256 khớp**, 0 missing. Evidence cũ
  (`pytest-d1-scope*.txt/.xml`, 330 passed, 73.17 s/72.07 s) vẫn nguyên vẹn và giữ nguyên làm
  evidence lịch sử (chạy trước `21c135e`).
- Cập nhật additive: giữ nguyên 16 entry cũ + toàn bộ field cũ (`phase`, `generated_at`,
  `repository`, `verdict`, `test_summary`, `not_run`), thêm:
  - 5 entry mới vào `files`: báo cáo `11-phase-d12-handoff.md` + 4 evidence mới
    (`pytest-d12-handoff.txt`, `pytest-d12-handoff.xml`, `ruff-d12-handoff.txt`,
    `git-diff-check-d12-handoff.txt`) → tổng **21 entry**.
  - block `handoff_d12`: `head_at_handoff=21c135e…`, `parent_head=74d7dff…`,
    `commit_21c135e_reviewed=true`, `old_manifest_generated_at=2026-12-17T07:41:04+00:00`,
    old evidence paths, new evidence paths, test summary mới (389/0/0/0, 78.31 s, 20 file),
    `files_changed_after_old_manifest` (các file additive của D.1.2 + chính manifest; không có
    file cũ nào bị sửa sau 14:41:04 trước D.1.2), danh sách `not_run`.
- SHA-256 verification sau lần ghi cuối cùng của manifest: **21/21 entry khớp**, 0 missing
  (thực hiện bằng script read-only sau khi manifest hoàn tất).
- Báo cáo `10-final-audit.md`, `00-preflight.md` và mọi báo cáo lịch sử khác **không bị sửa**.

## 8. C.4.1 compatibility

- 234 test C.4.1 compatibility pass (gồm 100 test cross-API Flask/FastAPI, 84 legacy frozen,
  33 closure, 9 shared service, 8 data integrity); không có regression.
- Selection payload/status/results/order/scores/source_provenance/warnings/limitations nhất quán
  giữa Flask và FastAPI trong scope test.
- `src/vuln2action/mapping/shared_capec.py` của `21c135e` chỉ format (AST-same); semantic thay đổi
  product code duy nhất nằm ở `pipeline/analyze.py:77` (F-1/F-2 ở mục 4.4).
- `reports/capec-shared-service/manifest.json` được tạo/cập nhật bởi commit ngoài `21c135e`; D.1.2
  không verify lại manifest C.4.1 (ngoài scope), chỉ ghi nhận file worktree sạch so với HEAD.

## 9. Security handoff — source-level findings (không gọi API runtime)

| # | Câu hỏi | Kết luận source-level | Bằng chứng |
|---|---|---|---|
| 1 | Flask `/api/analyze` có thể trả `exploit_code_snippet`? | **Có, có điều kiện**: `_flow_view`/`_generated_flow_view` gắn `"snippet": match["exploit_code_snippet"]` vào `exploit_code` của flow; response JSON có `flow`, `reference_flow`, `generated_flow`, và khi có code còn thêm `exploit_code_evidence`/`evidence_bundle` chứa `snippet`. Điều kiện: `technique_exploit_map.jsonl` có entry `exploit_code_snippet`; artifact mặc định `data/processed/reproduction/flow_dataset_stage2/technique_exploit_map.jsonl` **không tồn tại** trong checkout này (chỉ thấy `data/processed/reproduction/.exploitdb_code_smoke/output/technique_exploit_map.jsonl`). | `gui/app.py:163–189`, `205–231`, `443–467`, `665–667` |
| 2 | FastAPI response có thể chứa snippet không? | **Không thấy đường trả snippet trong source**: `AnalysisOutcome` không có field flow/exploit_code; `api/routes/analysis.py` trả `capec_selection`/`exploitdb` view từ `build_exploitdb_view` (direct/semantic chỉ metadata, similarity, provenance). | `src/vuln2action/pipeline/analyze.py:12–20`, `api/routes/analysis.py:119–141`, `src/vuln2action/exploitdb/{direct,semantic,aggregate}.py` |
| 3 | GUI có render raw snippet không? | **Không**: template chỉ hiện metadata + “PoC reference metadata only — raw snippet withheld by GUI policy”; không có `code.snippet`/`<pre>`; link dùng `code.source_url`. Test D.1 (`test_gui_remediation.py`, 20 pass) xác nhận template không render snippet. | `gui/templates/index.html:34–38, 54, 389` |
| 4 | GUI bind `127.0.0.1` hay địa chỉ khác? | **`127.0.0.1`** trong `gui/app.py:753` (`app.run(host="127.0.0.1", port=args.port, debug=False)`); docstring/README hướng dẫn localhost. Chưa kiểm tra runtime socket/binding thực tế; nếu đặt sau proxy/server khác có thể bị expose. | `gui/app.py:8, 753`; `README.md:247, 381` |
| 5 | `source_url` có được kiểm tra scheme trước khi render link? | **Không thấy validation scheme**: template render thẳng `<a href="{{ code.source_url }}" rel="noopener noreferrer">`; `code.source_url` lấy từ `match.get("exploit_code_source_url")` trong artifact, không qua allowlist `http/https`. Jinja autoescape chỉ chống phá HTML, không chặn URL scheme nguy hiểm (ví dụ `javascript:`) nếu artifact không đáng tin. `direct.source_url` chỉ hiển thị dạng text. Chưa runtime-verify. | `gui/app.py:180, 222`; `gui/templates/index.html:38, 257` |
| 6 | `is_verified_exploit` có bị thay đổi sai không? | **Không**: direct hardcode `False`; semantic candidate hardcode `False`; template text ghi `is_verified_exploit false`; grep toàn repo không có giá trị `True` trong source/runtime contract. Test D.1/ExploitDB pass. | `src/vuln2action/exploitdb/direct.py:171`, `semantic.py:153`, `gui/templates/index.html:328` |
| 7 | Có logging/persistence snippet không? | **Source-level: không thấy persistence/log snippet**: `gui/app.py` chỉ mở file để đọc (`path.open(encoding="utf-8")`), không `logging`/`write`/`print`; `api/main.py`, `api/routes/analysis.py` không có logger/FileHandler/ghi file; snippet chỉ nằm trong object response/EvidenceBundle in-memory. Chưa kiểm tra log mặc định của Werkzeug/uvicorn runtime (không chứa body request; request chỉ có `cve_id`/description). | grep `logging/write/open/print` trong `gui/app.py`, `api/**` |

Không thực thi snippet, không gọi API runtime, không mở rộng khai thác.

## 10. Remaining risks & exact next steps before Phase D.2

1. Chủ repo đóng/dừng Codex PID `10096` (và wrapper 22820/22492 nếu muốn) để loại bỏ hoàn toàn
   khả năng ghi ngoài ý muốn; sau đó chụp lại `git rev-parse HEAD` + `git status --short --branch`.
2. Review và quyết định commit/PR cho changeset D.1 hiện còn uncommitted (6 tracked modified +
   untracked D.1 artifacts/evidence/report D.1.2); không dùng `reset/clean` để “dọn”.
3. Mở phase riêng cho F-1/F-2 (candidate pool vs status policy/unprefixed CWE) nếu muốn đóng kín
   contract; thêm test tương ứng. Ngoài ra cân nhắc validate `source_url` scheme (http/https)
   trước khi render link trong GUI (finding security mục 9 #5).
4. Chủ repo xem xét việc `74d7dff` trộn C.4.1 + `gui/app.py` và `21c135e` đã có trên tracking ref
   `origin/main`; nếu muốn tách lịch sử cần kế hoạch backup + rebase force-push riêng (không làm
   trong D.1.2; khuyến nghị giữ nguyên lịch sử hiện tại nếu remote đã công khai).
5. Chạy `git fetch` (khi có mạng) và kiểm tra CI/GitHub thật cho `21c135e` trước khi merge/coi
   remote là đã xác minh; chạy full repository suite/browser rehearsal/T5 thật ở phase riêng nếu cần.
6. Chỉ tuyên bố `COMPLETE_HANDOFF` sau khi bước 1–4 hoàn tất và owner xác nhận trạng thái Git cuối.

## 11. Giới hạn của D.1.2

- Test chỉ phủ 20 file scope (389 test), không phải full repository suite; evidence 330 cũ vẫn là
  lịch sử chạy trước `21c135e`, không được dùng làm bằng chứng cho HEAD mới.
- Không có browser/Playwright/screen-reader, không T5 checkpoint/load/inference thật, không Docker,
  không NVD live/network, không training/benchmark nặng/PoC.
- `origin/main` chỉ là remote-tracking ref cục bộ; chưa fetch/không xác minh GitHub thật.
- Kết luận security là source-level, không runtime-verify API/bind/log/persistence.
- PID `10096` vẫn sống (dù idle/task_complete); trạng thái ổn định chỉ xác nhận trong cửa sổ
  15:11–15:20; có thể thay đổi nếu process được tác động sau đó.
