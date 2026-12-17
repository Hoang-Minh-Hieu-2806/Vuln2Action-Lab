# 00 — Preflight Audit (Phase D.0: GUI/UX & Demo Readiness)

- **Thời điểm bắt đầu:** 2026-12-16 19:00:27 (local, UTC+7)
- **Repository:** `Vuln2Action-Lab`
- **Branch:** `feat/llm-judge-eval`
- **HEAD:** `5f9ce801d76a2c89623686b62252eaebef2112d0` (`Add supplementary LLM judge evaluation`)
- **Phạm vi:** READ-ONLY audit đối với source, dữ liệu, checkpoint, benchmark, báo cáo C.2/C.3. Chỉ tạo thư mục mới `reports/gui-ux-audit/`.
- **Trạng thái thư mục báo cáo:** `reports/gui-ux-audit/` **chưa tồn tại** trước khi tạo (đã kiểm tra `Test-Path reports\gui-ux-audit` = False lúc 19:01).

## 1. Trạng thái working tree tại preflight

`git status --short`:

```text
 M README.md
 M api/main.py
 M api/routes/analysis.py
 M api/routes/cve.py
 M gui/app.py
 M gui/templates/index.html
 M src/vuln2action/connectors/nvd.py
 M src/vuln2action/domain/cve.py
 M src/vuln2action/mapping/exploit.py
 M src/vuln2action/retrieval/capec.py
 M tests/unit/test_gui.py
 M tests/unit/test_nvd.py
?? reports/capec-evaluation/
?? reports/capec-ranking-evaluation/
?? reports/exploitdb-integration/
?? reports/real-cve-demo/
?? scripts/build_exploitdb_mappings.py
?? src/vuln2action/connectors/cve_resolution.py
?? src/vuln2action/exploitdb/
?? tests/unit/test_cve_resolution.py
?? tests/unit/test_cve_resolution_api.py
?? tests/unit/test_exploitdb_api.py
?? tests/unit/test_exploitdb_gui_integration.py
?? tests/unit/test_exploitdb_integration.py
```

`git diff --check` tại 19:03 → exit code 0, không có whitespace error.

## 2. Concurrent writer (Codex — Phase C.3)

- Tiến trình `codex` PID 9808 vẫn sống; log session `rollout-2026-12-16T13-53-40-01a27da0-ce3f-7182-8e78-9401f5be0393.jsonl` tiếp tục tăng trong lúc audit (18:55 → 19:00:59 → 19:02:20).
- Session này đang chạy **Phase C.3 — CAPEC Ranking Policy Evaluation & Selection Protocol**, ghi file trong `reports/capec-ranking-evaluation/` (snapshot lúc 19:01: 31 file). Không thấy file runtime nào khác bị Codex sửa sau 15:47 (mtime các file tracked-modified giữ nguyên từ 10:17–15:52).
- Vì Codex đang ghi đồng thời, audit này **không đọc nội dung báo cáo C.3 đang được ghi dở để đưa ra kết luận**, không chỉnh sửa hay xóa gì trong đó. Sự toàn vẹn của `reports/capec-ranking-evaluation/` được ghi nhận là **CONCURRENT_MODIFICATION** (không tuyên bố bất biến tuyệt đối trong lúc Codex chạy).
- Mọi kết luận trong audit này chỉ dựa trên:
  - `gui/app.py`, `gui/templates/index.html`, `gui/static/style.css`
  - `api/main.py`, `api/routes/*.py`
  - `src/vuln2action/connectors/cve_resolution.py`, `src/vuln2action/exploitdb/*.py`, `src/vuln2action/generation/t5.py` (đọc để xác định lazy-load), `src/vuln2action/mapping/corpus.py`, `scripts/map_techniques_exploitdb.py`
  - `tests/unit/test_gui.py`, `tests/unit/test_exploitdb_gui_integration.py`
  - dữ liệu local trong `data/processed/...`, `data/external/...`, `evaluation/datasets/retrieval_benchmark.json`
  - HTTP read-only vào server đang chạy `GET /` và `GET /health` (không gọi `/api/analyze` trên server sống để tránh kích hoạt T5 nặng)
  - Flask test client chạy in-process bằng `PYTHONDONTWRITEBYTECODE=1`, với `checkpoint_path` trỏ tới đường dẫn không tồn tại để không nạp T5. Các request này chỉ đọc dữ liệu và render template, không ghi file.

## 3. Bằng chứng trạng thái runtime (đã kiểm tra)

- Tiến trình GUI đang chạy: PID 23212, `python gui/app.py`, bắt đầu 18:49:31, bind `127.0.0.1:5000`; working set ~88 MB tại 19:04 → **chưa nạp trọng số T5** (T5Generator lazy-load).
- `GET http://127.0.0.1:5000/health` → HTTP 200:

```json
{"capecs":615,"cves":3,"dataset":"data\\processed\\reproduction","predictions":0,"status":"ok","technique_mappings":0}
```

- `GET http://127.0.0.1:5000/` → HTTP 200, có 2 nút ví dụ `CVE-2024-0001`, `CVE-2024-0002` (đều là sample CVEs giả), có section ExploitDB.
- Các artifact thực tế trong checkout:

| Đường dẫn | Trạng thái |
|---|---|
| `data/processed/reproduction/cves.jsonl` | tồn tại, 1.004 bytes, 3 CVE mẫu giả (`SAMPLE (fake)`) |
| `data/processed/reproduction/capec.json` | tồn tại, 615 CAPEC (không có trường status/deprecated/obsolete) |
| `data/processed/reproduction/cve_capec_candidates.jsonl` | tồn tại, chỉ chứa candidate cho 3 CVE mẫu |
| `data/processed/reproduction/splits.json` | tồn tại (train = CVE-2024-0001, CVE-2024-0002) |
| `data/processed/reproduction/cve_capec_selection/capec_predictions_word2vec_all.jsonl` (thư mục `capec_selection/`) | **KHÔNG tồn tại** |
| `data/processed/reproduction/flow_dataset_stage2/technique_exploit_map.jsonl` | **KHÔNG tồn tại** |
| `evaluation/datasets/retrieval_benchmark.json` | tồn tại, 9 case CVE thật (RET-001…RET-009, `labels_source`: NVD 2.0 API, downloaded 2026-10-27) |
| `data/external/exploitdb/metadata.jsonl` + `manifest.json` | tồn tại (21.595.406 bytes) |
| `data/processed/exploitdb_mapping/technique_edb_word2vec.jsonl` + `mapping_manifest.json` + `direct_cve_edb.jsonl` | tồn tại |
| `data/external/stage1_ttalgies/t5_stage1_paper_target_fp32/checkpoint-3465/model.safetensors` | tồn tại, 891.644.712 bytes → checkpoint mặc định sẽ được `create_app` tự phát hiện |

## 4. Cam kết phạm vi

- Không sửa runtime source (Flask/FastAPI/templates/CSS/JS).
- Không sửa dataset, benchmark, checkpoint, exploitdb artifacts.
- Không sửa/ghi đè báo cáo C.2 (`reports/capec-evaluation/`) hoặc C.3 (`reports/capec-ranking-evaluation/`).
- Không checkout/switch/reset/clean/stash/restore/commit/push.
- Không chạy Docker, không tải dữ liệu, không chạy exploit/PoC, không chạy benchmark nặng, không gọi T5 inference.
- Không chạy `pytest` (để tránh cache/artifact dùng chung); dùng đọc source + unit test hiện có làm tài liệu tham chiếu + test client in-process với `PYTHONDONTWRITEBYTECODE=1`.
- Chỉ tạo file báo cáo trong `reports/gui-ux-audit/` (11 file báo cáo + `manifest.json`).

## 5. Ghi chú về phát hiện đồng thời

Codex tiếp tục hoạt động trong lúc audit. Bất kỳ thay đổi nào của Codex trong `reports/capec-ranking-evaluation/` là ngoài phạm vi kiểm soát của audit này. Kết luận về repository integrity ở `09-final-audit.md` sẽ tách rõ:
- phần runtime/source/dataset (đã đối chiếu SHA-256 trước–sau audit: không đổi),
- phần `reports/capec-ranking-evaluation/` (có concurrent writer → ghi nhận `CONCURRENT_MODIFICATION`, không tuyên bố PASS bất biến).
