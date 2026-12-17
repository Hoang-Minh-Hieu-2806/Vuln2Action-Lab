# Kịch bản demo cuối kỳ — Vuln2Action-Lab

Thời lượng đề xuất: 6–8 phút. Kịch bản chính không khởi động Docker, không fetch dữ liệu, không thực thi PoC. Dùng checkout fixture hiện có. Chỉ trình bày artifact Docker PASS như kết quả lab lịch sử nếu còn thời gian và giải thích rõ phạm vi toy lab.

## 1. Chuẩn bị

Tại thư mục repository, mở PowerShell:

```powershell
python -m gui.app --help
python scripts/verify_demo_freeze.py
```

Verifier phải kiểm tra artifact freeze có verdict `SIMULATED` và provider `rule_based`. Nếu verifier lỗi, bỏ phần trình bày artifact và báo lỗi; không sửa artifact.

## 2. Demo CLI mô phỏng (1 phút)

```powershell
vuln2action --list-samples
vuln2action --sample CVE-2024-0001 --json-only
```

Chỉ rõ `status=SIMULATED`, provider `rule_based`, có evidence/provenance. Đây là pipeline demo fixture; chưa phải T5 và chưa phải Docker PASS.

## 3. GUI reference flow (2–3 phút)

Chạy reference-only để không nạp checkpoint mặc định:

```powershell
python gui/app.py --checkpoint .\checkpoint-disabled --port 5000
```

Mở `http://127.0.0.1:5000`, nhập `CVE-2024-0001`. Chỉ rõ:

- CVE/CAPEC và score là selection trên fixture nhỏ.
- Flow hiển thị là `reference_flow`, không phải T5-generated.
- Generation status là unavailable ở chế độ này.
- Nếu PoC reference hiện ra, đó là nội dung không tin cậy được trích dẫn; không thực thi.

Dừng server bằng Ctrl+C.

## 4. Metrics và đối chiếu paper (2 phút)

Mở `reports/execution/paper-alignment-matrix.md` và bảng metric trong `docs/paper-deviation-report-vi.md`.

Phải nói chính xác:

- Paper Table 5 T5 BLEU 0.7589; repo T8 group-test corpus BLEU 0.2581, ROUGE-L F1 0.2808, 8,303 mẫu, 18 output khác nhau. Khác protocol; output có collapse.
- Paper CAPEC 89/100 được đánh giá thủ công; repo 87/100 thuộc benchmark circular. Bộ độc lập chỉ 21 trường hợp, coverage 12/21.
- Checkpoint có weights epoch 5, nhưng demo reference-only không gọi checkpoint. Không tuyên bố generated flow đã qua lab.
- Human evaluation 20 CVE/3 chuyên gia, FLAN-T5 BASE và resource A100 chưa được tái hiện.
- Có phép đo local riêng cho rule-based CPU path trên 20 CVE pilot × 3 lượt; không bao gồm T5/lab và không so sánh được với A100 (`reports/execution/resource-measurement-20261215.md`).

## 5. Lab artifact tùy chọn (1 phút)

Có thể mở `artifacts/demo/cve-001/evidence/report.md` để chỉ ra local toy lab vulnerable/patched validator. Gọi đúng phạm vi: artifact hiện có của lab cô lập, không phải kiểm chứng T5 hay CVE thực. Không chạy Docker mới trong buổi báo cáo nếu chưa rehearsal riêng.

Artifact `artifacts/demo/final-cve001-20261123T065251Z/` khác với PASS artifact: đó là SIMULATED và đã freeze. Không tráo hai kết quả.

## Screenshot checklist

- Màn hình GUI có CVE input và nhãn `Reference execution flow`.
- Trang generation status cho thấy unavailable trong reference-only demo.
- Ma trận paper-alignment và bảng kết quả T5/CAPEC.
- Nếu mở artifact lab: chụp chính report đã lưu, không tạo verdict mới.

## Khôi phục khi lỗi

- Nếu cổng 5000 đang bận, dùng `--port 5050` và mở `127.0.0.1:5050`.
- Nếu GUI báo dataset incomplete, dừng demo GUI và dùng CLI sample; không chạy dataset builder vì có thể ghi đè processed output.
- Nếu checkpoint bị nạp ngoài dự kiến, dừng server; lệnh trên truyền rõ một path không tồn tại để giữ reference-only.
- Nếu verifier frozen demo lỗi, không sửa hash/artifact; trình bày limitations từ báo cáo.

## Câu limitations bắt buộc

“Đây là prototype bám theo một số stage của paper. Demo GUI đang hiển thị flow tham chiếu từ CAPEC, không phải output T5. Kết quả T5 trên test chia theo nhóm thấp hơn paper và có hiện tượng lặp đầu ra. PoC được hiển thị có provenance nhưng không tự thực thi. Chúng tôi chưa tái hiện FLAN-T5, resource A100 hay đánh giá 3 chuyên gia; phép đo CPU rule-based riêng không tương đương A100.”
