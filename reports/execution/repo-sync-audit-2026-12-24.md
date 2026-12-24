# Repo sync audit — 2026-12-24

Mục tiêu: rà soát các tài liệu/code đang hoạt động sau khi hoàn tất báo cáo, gói PoC/exploit
template và mini-lab, đồng bộ mẫu demo về tập test T8 đã xác minh, giữ nguyên mọi giới hạn
trung thực. Không tạo exploit chạy được và không chạy lại thí nghiệm Kaggle/T5 trong đợt này.

## 1. Phát hiện và đã sửa

| Vấn đề | Trạng thái trước | Đã sửa |
|---|---|---|
| Mẫu demo GUI lệch protocol | GUI mặc định nạp `demo_seed45_test.json` (`CVE-2023-40299`, `CVE-2021-27780`); seed 45 `PROVENANCE_UNVERIFIED`, và đối chiếu T8 seed 42 thì cả hai thuộc **train** | Thêm `evaluation/datasets/demo_t8_test.json` với 3 CVE test T8; đổi `DEFAULT_DEMO_BENCHMARK`, nhãn template và test GUI sang T8 |
| File seed-45 cũ vẫn tự nhận là test | `dataset_split: "seed-45 test (group-disjoint)"` | Đổi thành `seed-45 legacy (PROVENANCE_UNVERIFIED)`; template cảnh báo không dùng làm bằng chứng test |
| Hướng dẫn demo chính thức còn trỏ seed-45 | `FINAL_DEMO_GUIDE.md`, `dataset_process_report.md`, `final-demo-script-vi.md` | Đồng bộ sang 3 CVE test T8, T8 split 41.381 / 5.736 / 8.303, BLEU 0,1640 / ROUGE-L F1 0,2808; ghi rõ seed 45 là lịch sử |
| Báo cáo và claim bảo vệ | Đã cập nhật một phần, còn câu "GUI mặc định seed-45" | Cập nhật `docs/bao-cao-do-an-vi.md`, `docs/gui-report-vi.md`, `docs/defense/defense-claims-vi.md`, `limitations-slide.md` |
| `limitations-slide` / report T8 | Header report T8 còn "RETRAIN QUEUED — METRICS PENDING" | Đổi thành `COMPLETE — fixed TEST evaluated once`; thêm PoC/mini-lab limitation |
| Manifest artifact lệch hash trên Windows | `write_text` tạo CRLF làm SHA-256 khác manifest | `scripts/generate_test_poc_artifacts.py` ghi byte UTF-8 LF; sinh lại, kiểm tra toàn bộ hash khớp |
| Test baseline cây `labs` | Hash cũ không còn khớp sau khi thêm mini-lab và sửa `labs/README.md` | Test baseline gồm cả file chưa commit (trừ file gitignore) và cập nhật hash; `test_protected_paths` pass |
| Test GUI còn kỳ vọng seed-45 | 2 test GUI fail khi đổi sang T8 | Cập nhật test và thêm test nhãn legacy unverified; 16 test GUI pass |

## 2. Trạng thái artifact demo (đã kiểm lại trong phiên)

- `artifacts/test-poc-demo/<CVE>/manifest.json`: `split: test`, `execution_status: NOT_EXECUTED`,
  `validation_status: STATIC_ONLY`; toàn bộ `files_sha256` khớp byte trên đĩa.
- `artifacts/test-poc-demo/lab_verification.json`: `real_cve_reproduced: false`;
  CVE-2000-1205 `UNENCODED_REFLECTION_OBSERVED`; CVE-2002-2305
  `SQL_ERROR_SIGNATURE_OBSERVED`; CVE-1999-0022 không chạy; cả hai probe `returncode=0`.
- `scripts/run_mini_lab_probes.py` chỉ target `127.0.0.1:18080` (Flask tổng hợp
  `labs/mini-lab-test-set/app.py`), tự tắt sau khi chạy.
- `python scripts/verify_demo_freeze.py` → `DEMO FREEZE VERDICT: PASS` cho artifact lịch sử
  `final-cve001-20261123T065251Z` (`SIMULATED`, `rule_based`, 14 SHA-256 entries).
- Kiểm tra thô artifact `.txt/.json` không chứa token thực thi (`shell=True`, `os.system`,
  `subprocess`, `rm -rf`, `nc -e`, `bash -i`, `/bin/sh`).

## 3. Kiểm thử

- Đích: `python -m pytest tests/unit/test_protected_paths.py tests/unit/test_demo_workspace.py -q`
  → 17 passed (trước khi thêm test legacy); 3 test template/T8/legacy sau cùng → 3 passed.
- Toàn bộ test suite: `python -m pytest -q --basetemp "$env:TEMP\v2a-pytest-full2"`
  → **991 passed, 6 skipped, 1 warning** (warning chỉ là `PermissionError` ghi cache pytest
  trên Windows). Lần chạy này bắt đầu trước khi thêm 1 test legacy; test đó đã chạy đích
  và pass (3/3 cùng test T8/template). Tổng số test hiện tại của repo là 992 pass + 6 skip
  nếu chạy lại toàn bộ.

## 4. Điểm vẫn chưa thể xác minh / không tuyên bố

- Không có đánh giá con người (N=0).
- Không có trọng số T5 đầy đủ trong repo nên không chạy lại inference T5; kết quả T8 được đọc
  từ artifact đã tải và đối chiếu membership, không chạy lại mô hình.
- Mini-lab là app tổng hợp, **không** phải CVE thật và không chứng minh khai thác được CVE thật.
- Seed 45 vẫn `PROVENANCE_UNVERIFIED`, chỉ còn là tài liệu lịch sử.
- Không có commit/push nào được thực hiện trong phiên; thay đổi nằm ở working tree.

## Kết quả cuối

- Full pytest: 991 passed, 6 skipped; test legacy bổ sung sau đó pass đích.
- Không còn tham chiếu active nào tới GUI mặc định seed-45 (chỉ còn ghi chú lịch sử đã
  gắn nhãn `PROVENANCE_UNVERIFIED`).
- Không commit/push; toàn bộ thay đổi ở working tree để người dùng rà trước khi nộp.
