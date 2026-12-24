# Gói demo exploit code và PoC cho 3 CVE thuộc tập test

## 1. Phạm vi và cách hiểu "exploit"

Trong paper Vuln2Action, "Exploit" là pha thứ ba của chuỗi Explore/Experiment/Exploit; đầu ra là **văn bản mô tả luồng**, không phải mã khai thác chạy được. Gói demo này theo đúng phạm vi đó:

| Thành phần | File | Nguồn / nhãn |
|---|---|---|
| Luồng do T5 sinh | `flow_model_generated.txt` | `MODEL_GENERATED` (checkpoint `ttalgies/v2a-t8-train-output/final`) |
| Exploit code tham chiếu | `exploit_reference.txt` (template chung), `exploit_reference_cve.txt` (probe riêng theo CVE) | `GENERATED_TEMPLATE`, không fetch từ ExploitDB |
| PoC draft | `poc_draft.json`, `poc_draft_cve.json` | lệnh `curl` read-only, `NOT_EXECUTED`, `STATIC_ONLY` |
| Bằng chứng chạy local | `artifacts/test-poc-demo/lab_verification.json` | `SYNTHETIC_MINI_LAB`, `LAB_PROBE_ONLY` |

Không có exploit/PoC chạy được cho CVE thật: không trích xuất dữ liệu, không bypass đăng nhập, không shellcode, không crash.

## 2. Ba CVE (đều thuộc `test` trong `split_assignments.jsonl`)

| Vai trò | CVE | CAPEC | Probe | Kết quả trên mini-lab |
|---|---|---|---|---|
| Làm tốt | CVE-2000-1205 | CAPEC-588 DOM-Based XSS | `xss_reflection_probe` tại `/cgi-bin/printenv.pl?q=<b>V2A_XSS_PROBE</b>` (marker HTML lành tính) | `UNENCODED_REFLECTION_OBSERVED` |
| Trung bình | CVE-1999-0022 | CAPEC-540 Overread Buffers | không có probe riêng an toàn (buffer overflow cục bộ); chỉ baseline `generic_http` | không chạy |
| Thất bại | CVE-2002-2305 | CAPEC-7 Blind SQL Injection | `sqli_error_probe` tại `/agentadmin.php` với `agentname`, `agentpassword` (`1'`) | `SQL_ERROR_SIGNATURE_OBSERVED` trên cả hai tham số |

Artifact nằm trong `artifacts/test-poc-demo/<CVE>/`, gồm: `flow_model_generated.txt`, `workflow.json`, `poc_draft.json`, `exploit_reference.txt`, `manifest.json`; thêm `exploit_reference_cve.txt`, `poc_draft_cve.json` cho hai CVE có probe riêng. Manifest ghi `split: test`, `flow_source: MODEL_GENERATED`, `exploit_code_source: GENERATED_TEMPLATE`, `execution_status: NOT_EXECUTED`, `validation_status: STATIC_ONLY`, `cve_profile`. `files_sha256` trong manifest khớp SHA-256 của byte file (đã kiểm tra sau khi sinh; file ghi UTF-8 LF để hash ổn định giữa Windows/Linux).

## 3. Bằng chứng chạy trên mini-lab

`labs/mini-lab-test-set/app.py` là app Flask tổng hợp, bind `127.0.0.1:18080`, không phải CVE thật. `scripts/run_mini_lab_probes.py` chạy hai probe ở trên (target loopback) và ghi `artifacts/test-poc-demo/lab_verification.json`:

- CVE-2000-1205: `[200] Content-Type='text/plain; charset=utf-8'` → `RESULT: UNENCODED_REFLECTION_OBSERVED`.
- CVE-2002-2305: `[agentname 500] new SQL error markers=['sqlite']`, `[agentpassword 500] new SQL error markers=['sqlite']` → `RESULT: SQL_ERROR_SIGNATURE_OBSERVED`.
- CVE-1999-0022: không chạy (không có probe riêng an toàn).

`real_cve_reproduced: false` — kết quả chỉ chứng minh probe chạy được trên app tổng hợp.

## 4. Tái tạo

```bash
python scripts/generate_test_poc_artifacts.py
python scripts/run_mini_lab_probes.py
```

## 5. Giới hạn / không claim

- Không phải exploit chạy được cho CVE thật; không chứng minh CVE thật khai thác được.
- Endpoint và method (GET) của CVE-2002-2305 là giả định từ mô tả CVE, chưa kiểm chứng trên ứng dụng thật.
- Chưa có đánh giá con người (N=0) và chưa có reviewer cho luồng sinh.
- Mini-lab chỉ minh họa lớp lỗi reflection và SQLi; không đại diện cho CVE-1999-0022 (buffer overflow cục bộ).
