# 00 — Preflight (Phase D.1 — GUI/UX Remediation & Post-C.4.1 Integration)

Thời điểm thực hiện: 2026-12-17 (UTC+7), bắt đầu sau khi Phase D.0 audit và Phase C.4.1
(Shared CAPEC Service) đã hoàn tất. Báo cáo này ghi nhận baseline **trước khi sửa source GUI**.

## 1. Trạng thái repository tại baseline

| Mục | Giá trị |
|---|---|
| Repo | `Vuln2Action-Lab` |
| Branch | `main` |
| HEAD | `407dc05f692b990e7067f94cdfd6cfe00050ae36` (`Merge evidence sprint into main`) |
| Baseline JSON | `reports/gui-ux-remediation/preflight-baseline.json` (734 file trong scope `src/`, `gui/`, `api/`, `tests/`, `docs/`, `scripts/`, `evaluation/`, `reports/` + `README.md`, `pyproject.toml`) |
| Baseline hashes | SHA-256 từng file trong `preflight-baseline.json` (loại trừ cache `.pytest_cache`/`__pycache__`/`.ruff_cache`/`.tmp`) |

### 1.1 Git status tại baseline

Tracked files đã bị sửa **trước** Phase D.1 (từ Phase C.4.1, giữ nguyên không revert):

- `api/main.py`
- `api/routes/analysis.py`
- `gui/app.py`
- `src/vuln2action/connectors/cve_resolution.py`
- `src/vuln2action/pipeline/analyze.py`
- `tests/unit/test_gui.py`

Untracked chính (từ C.4.1 / các phase trước, không xóa):

- `reports/capec-shared-service/`
- `reports/gui-ux-audit/` (D.0 — chỉ đọc, không sửa)
- `src/vuln2action/mapping/shared_capec.py`
- `tests/fixtures/capec_c41_legacy.json`
- `tests/unit/test_{capec_closure,capec_data_integrity,capec_legacy_frozen,capec_shared_api_contract,shared_capec_service}.py`
- `.tmp/`, `reports/capec-ranking-evaluation/results*/` (không đụng tới)

Không có thao tác `git reset/clean/stash/checkout/restore`, không xóa untracked, không commit/push
trong Phase D.1.

### 1.2 Scope được phép sửa trong Phase D.1

- `gui/app.py`, `gui/templates/index.html`, `gui/static/style.css`, `gui/static/app.js` (mới)
- `tests/unit/test_gui.py`, `tests/unit/test_exploitdb_gui_integration.py`,
  `tests/unit/test_gui_remediation.py` (mới)
- `README.md`, `docs/gui-report-vi.md`
- `reports/gui-ux-remediation/` (deliverables Phase D.1)

**Không sửa**: Shared CAPEC Service (`src/vuln2action/mapping/shared_capec.py` và các module
relationship provider/candidate generator/ranking strategies), FastAPI routes (`api/**`),
core CVE resolver (`src/vuln2action/connectors/cve_resolution.py`), pipeline
(`src/vuln2action/pipeline/analyze.py`), dataset/labels/benchmark/checkpoints, report
C.2/C.3/C.4/C.4.1/D.0.

### 1.3 Xác nhận Codex idle

- Session Codex C.4.1: `~/.codex/sessions/2026/12/17/rollout-2026-12-17T13-30-18-01a282b1-b27f-78f2-a44e-f71b832635e5.jsonl`
- Trạng thái cuối: `task_complete` lúc 13:49:59 (+07), PID 12344 idle, không còn tiến trình sửa source.
- Baseline hash tại 14:08:01 (+07) ghi nhận toàn bộ working tree (bao gồm thay đổi C.4.1);
  không có dấu hiệu file bị sửa đồng thời sau baseline.

## 2. Phạm vi điều tra / nguồn findings

- D.0 audit: `reports/gui-ux-audit/` (00–09 + manifest) — 13 findings:
  - High: GUI-01, GUI-04
  - Medium: GUI-02, GUI-03, GUI-05, GUI-06
  - Low: GUI-07, GUI-08, GUI-09, GUI-10, GUI-11, GUI-12, GUI-13
- C.4.1 contract: `reports/capec-shared-service/06-response-contract.md`,
  `13-final-audit.md`, `18-phase-c4-closure.md`, source `src/vuln2action/mapping/shared_capec.py`.
- Source đã đọc trước khi sửa: `gui/app.py` (C.4.1), `gui/templates/index.html`,
  `gui/static/style.css`, `docs/gui-report-vi.md`, `README.md`, tests GUI/ExploitDB,
  `src/vuln2action/exploitdb/{aggregate,direct,semantic}.py`,
  `src/vuln2action/connectors/cve_resolution.py`.

## 3. Dữ liệu/runtime baseline (read-only, không gọi mạng/T5)

- `data/processed/reproduction/cves.jsonl`: 3 CVE demo fixture giả `CVE-2024-0001..0003`
  (description bắt đầu `SAMPLE (fake):`).
- `data/processed/reproduction/capec.json`: 615 CAPEC record.
- `evaluation/datasets/retrieval_benchmark.json`: 9 CVE thật, snapshot `2026-10-27`.
- Không có `capec_selection/capec_predictions_word2vec_all.jsonl` và
  `flow_dataset_stage2/technique_exploit_map.jsonl` trong checkout ⇒ `predictions=0`,
  `technique_mappings=0` khi `/health`.
- Full dataset 114.560 CVE là external/unbundled, **không có trong clean checkout**.
- `DEFAULT_T5_CHECKPOINT` trên đĩa có `model.safetensors` (~891 MB) nhưng Phase D.1
  **không nạp/không chạy T5** (mọi test dùng spy/mock/fixture, `enable_generation=False`
  hoặc generator giả).

## 4. Ràng buộc đã tuân thủ

- Không chạy Docker, T5 inference/checkpoint loading thật, training, download, NVD live API,
  exploit/PoC, heavy benchmark, không tạo child process mạng.
- Mọi kiểm chứng dùng Flask test client + fixture/mock/spy trong pytest.
- Không sửa backend để né lỗi; nếu có contract gap ghi rõ trong `01-c4-integration-audit.md`.
- Encoding UTF-8; báo cáo tiếng Việt có dấu đọc đúng bằng UTF-8 (không dùng PowerShell
  `Get-Content` mặc định để kết luận encoding).

## 5. Kết luận preflight

**PASS** — baseline đã khóa bằng SHA-256, scope rõ ràng, không có blocker kỹ thuật; bắt đầu
sửa GUI theo thứ tự GUI-01 → GUI-04 → medium → low → docs/tests/reports.

## 6. Addendum sau khi phát hiện HEAD thay đổi (14:13:49 +07)

Trong lúc Phase D.1 đang thực hiện, một commit **bên ngoài session này** đã được tạo:

- Commit `74d7dffe1cf9c33ef7490e990d95e75ae6ab526e` — “Close shared CAPEC service validation”,
  author/committer `minhiwu_286 <hieuacong555@gmail.com>`, thời điểm `2026-12-17 14:13:49 +07:00`,
  parent `407dc05…`.
- Commit gom C.4.1 (`api/**`, `src/vuln2action/**`, `reports/capec-shared-service/**`) **và**
  `gui/app.py` đang sửa dở của Phase D.1 (+409 dòng).
- Phase D.1 **không** chạy `git add/commit/push`; phát hiện qua `git log -1` khi đối chiếu baseline.
- Không thực hiện reset/revert/amend để tránh phá commit; ghi nhận trung thực tại
  `09-regression-audit.md` §1 và `10-final-audit.md`.
- `preflight-baseline.json` giữ nguyên giá trị lịch sử (HEAD `407dc05…`); mọi so sánh sau đó dùng
  bảng bổ sung trong `09-regression-audit.md`.
