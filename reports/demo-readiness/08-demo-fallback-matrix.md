# Demo fallback matrix

| Tình huống | Hành động | Cách diễn giải an toàn |
|---|---|---|
| Port 5000 đang bận | Không kill/reuse mù quáng. Xác định owner; nếu không phải mình thì dừng. Có thể đổi port trực tiếp trong lệnh factory nếu chắc chắn app hỗ trợ. | Không nói server D.3 là dịch vụ có sẵn. |
| GUI không khởi động | Chuyển sang test evidence và CLI sample nếu dependencies sẵn có. | Không gọi CLI thay browser verification. |
| GUI request timeout | Giữ input, đợi server xử lý; retry một lần sau khi xác nhận server. | Timeout không chứng minh pipeline hỏng hoặc result đã bị hủy phía server. |
| CVE không có trong local data | Dùng `CVE-2099-12345` để trình bày not-in-local-dataset. | Không gọi đó là NVD no-match vì live NVD tắt. |
| Sample fixture | Dùng `CVE-2024-0001` chỉ khi trỏ badge SAMPLE/FAKE. | Không trình bày như real CVE. |
| CAPEC không được chọn | Giải thích mapping unavailable/no selection theo trạng thái. | Không dựng CAPEC hoặc suy diễn ground truth. |
| ExploitDB direct no-match | Dùng status no-match ở Spring4Shell. | No-match trong snapshot không chứng minh không tồn tại exploit. |
| ExploitDB semantic unavailable | Chỉ đọc status/hạn chế artifact. | Không gọi semantic output là exploit đã xác minh. |
| T5/checkpoint không hoạt động | Giữ reference-only mode; bỏ phần generated. | Không tải checkpoint, không gọi reference flow là model output. |
| Docker không sẵn | Bỏ local lab; dùng CI run #81 nếu cần. | Ghi rõ remote CI; frozen/CLI output vẫn là SIMULATED. |
| Seed-45 bị hỏi | Nêu `PROVENANCE_UNVERIFIED`, validation metadata, notebook intended test input, thiếu source bytes/manifest. | Không trích metrics như fixed-test/generalization. |
| Browser không sẵn lần demo sau | Dùng ảnh/evidence D.3 để thảo luận, không giả lập browser verification. | Nói lần rehearsal thực tế trước đây và thời điểm; không nói runtime hiện đang hoạt động. |
