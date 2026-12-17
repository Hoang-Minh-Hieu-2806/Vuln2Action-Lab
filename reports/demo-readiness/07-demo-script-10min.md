# Demo script tiếng Việt — 10 phút

## Khởi chạy

Repository root, PowerShell:

```powershell
python -c "from gui.app import create_app; app=create_app(enable_generation=False, enable_nvd_lookup=False); app.run(host='127.0.0.1', port=5000, debug=False, use_reloader=False)"
```

Mở `http://127.0.0.1:5000/`. Không thay đổi cấu hình trong lúc trình diễn; NVD lookup và T5 để tắt.

## Trình tự

**0:00–1:00 — Mô hình dữ liệu.** Giải thích pipeline CVE→CWE→CAPEC và hai nguồn CVE: local reproduction fixture vs local retrieval snapshot. Đọc thông báo: không chạy exploit; similarity không phải probability.

**1:00–2:30 — CVE-2021-44228.** Chạy Log4Shell. Đọc nguồn snapshot, CWE-20/400/502/917, trạng thái selection và candidate count. Nói score là uncalibrated, CAPEC là ranking theo CWE evidence.

**2:30–3:30 — ExploitDB.** So sánh direct exact CVE metadata với Word2Vec semantic candidates. Đọc hash/status caveat nếu hiện. Nói metadata không xác minh source code, compatibility, exploitability hay execution. Không mở URL nguồn.

**3:30–4:30 — CVE-2017-5638.** Chạy Struts. Direct metadata match được phân biệt với CAPEC selection; không biến việc thiếu CAPEC thành hệ thống match hay lỗi.

**4:30–5:15 — CVE-2022-22965.** Chạy Spring4Shell. Nêu no direct match là kết quả của local snapshot, không phải khẳng định không tồn tại exploit.

**5:15–6:00 — Description-only.** Xóa CVE, nhập mô tả benign: `A benign descriptive example for validation, without an exploit payload.` Giải thích unverified user input, không có CVE/CWE/NVD identity, ranking chỉ theo description similarity.

**6:00–6:45 — Fake vs unknown.** Chạy `CVE-2024-0001`, chỉ badge fake. Sau đó `CVE-2099-12345`, đọc `NOT_IN_LOCAL_DATASET`; không có result section cũ hay fabricated mapping.

**6:45–7:30 — Loading/error/accessibility.** Nêu form giữ input, timeout message và retry. Cho thấy skip link bằng Tab và label input. Không tuyên bố WCAG compliance.

**7:30–8:20 — T5/reference.** Generation disabled; CAPEC reference flow không phải generated flow. Không load checkpoint trong buổi demo.

**8:20–9:20 — CLI mô phỏng.** Terminal mới tại repo root:

```powershell
vuln2action --list-samples
vuln2action --sample CVE-2024-0001 --json-only
```

Expected `provider=rule_based`, `result.status=SIMULATED`, 5 steps. Không thêm cờ `--execute`.

**9:20–10:00 — Hạn chế và chốt.** Nêu CI run #81 Docker lab pass là remote CI; local Docker không chạy. Human N=0; FLAN/SBERT NOT EVALUATED. Seed 45 provenance unverified; không trình metric đó như test. Kết thúc bằng giới hạn so với paper.

Dừng server mình mở bằng Ctrl-C. Không tắt process khác.
