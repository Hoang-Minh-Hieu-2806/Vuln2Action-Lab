# Demo script tiếng Việt — 7 phút

## Chuẩn bị

Từ repository root, mở một terminal:

```powershell
python -c "from gui.app import create_app; app=create_app(enable_generation=False, enable_nvd_lookup=False); app.run(host='127.0.0.1', port=5000, debug=False, use_reloader=False)"
```

Mở `http://127.0.0.1:5000/`. Đây là lệnh đã dùng trong D.3; không bật T5/NVD. Nếu port bận, không tắt tiến trình khác; dùng port khác chỉ sau khi xác nhận hỗ trợ và sửa `app.run` port rõ ràng.

## Lời dẫn theo thời gian

**0:00–0:45 — Giới hạn demo.** Nói: “Đây là GUI local, đọc metadata và xếp hạng tham chiếu. Không chạy exploit; điểm similarity không phải xác suất; T5 đang tắt.” Chỉ form và nhãn nguồn local.

**0:45–2:15 — Log4Shell.** Nhập `CVE-2021-44228`, Analyze. Chỉ dòng “local retrieval benchmark snapshot”, CWE nguồn snapshot và CAPEC prediction. Giải thích CAPEC là candidate từ CWE, không phải ground truth CVE→CAPEC. Chỉ direct ExploitDB exact metadata và semantic candidate riêng biệt; không nói chúng đã xác minh/đã chạy exploit.

**2:15–3:15 — Struts.** Nhập `CVE-2017-5638`. Nêu direct match metadata tồn tại. Nếu CAPEC selection vắng, giải thích đó là không có selection cho input hiện tại, không phải hệ thống lỗi và không được suy ra exploitability.

**3:15–4:00 — No match.** Nhập `CVE-2022-22965`. Chỉ trạng thái no direct match. Nói no-match trong snapshot không chứng minh ngoài đời không có exploit.

**4:00–4:45 — Fake sample.** Nhập `CVE-2024-0001`. Trỏ badge `SAMPLE / FAKE DATA`; đây là fixture để demo, không phải CVE thật.

**4:45–5:30 — Unknown.** Nhập `CVE-2099-12345`. Nêu local dataset không có record; không tạo mapping giả.

**5:30–6:20 — Reference-only.** Chỉ phần generation báo unavailable và CAPEC reference flow. Nói không có T5 output, không có thực thi lab.

**6:20–7:00 — Chốt.** CLI tùy thời gian: `vuln2action --sample CVE-2024-0001 --json-only`. Kết quả `rule_based`/`SIMULATED`; nhấn mạnh đây không phải Docker PASS. Dừng server bằng Ctrl-C trong terminal do mình mở.

## Câu cần nói rõ

Seed-45 test provenance hiện `PROVENANCE_UNVERIFIED`; không trình bày metrics đó như fixed-test result. Human evaluation N=0; FLAN/SBERT chưa đánh giá; Docker chỉ có CI run #81, không chạy local. Không tuyên bố paper reproduction hoàn chỉnh.
