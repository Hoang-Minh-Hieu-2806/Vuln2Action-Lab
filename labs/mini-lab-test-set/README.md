# Mini-lab tổng hợp cho probe read-only (tập test)

**Không phải bản tái hiện CVE thật và không phải môi trường production.** Đây là app Flask nhỏ, bind `127.0.0.1` only, không chứa dữ liệu thật, minh họa hai lớp lỗi để chạy thử các probe read-only của 3 CVE test.

- `/cgi-bin/printenv.pl?q=...` — trả lại tham số `q` không encode HTML (minh họa lớp XSS reflection của CVE-2000-1205).
- `/agentadmin.php?agentname=...&agentpassword=...` — ghép chuỗi SQL trên SQLite in-memory (minh họa lớp SQLi của CVE-2002-2305).
- `/` — baseline.

Chạy lab:

```bash
python labs/mini-lab-test-set/app.py
```

Chạy probe read-only và ghi bằng chứng:

```bash
python scripts/run_mini_lab_probes.py
```

Kết quả ghi vào `artifacts/test-poc-demo/lab_verification.json` với nhãn `SYNTHETIC_MINI_LAB`, `real_cve_reproduced: false`, `LAB_PROBE_ONLY`. Không dùng lab này cho CVE thật, không đưa ra production, không thêm dữ liệu thật.
