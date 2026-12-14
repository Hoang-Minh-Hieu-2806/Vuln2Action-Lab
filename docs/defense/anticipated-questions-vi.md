# Câu hỏi dự kiến khi bảo vệ

### 1. Đồ án tái hiện paper được bao nhiêu phần trăm?

Theo rubric coverage implementation đã công khai trong `reports/execution/paper-alignment-matrix.md`, điểm là 47.7/100. Đây là estimate có trọng số cho code, artifacts và evaluation coverage; không phải phần trăm scientific reproduction. Các kết quả chính chưa khớp protocol paper.

### 2. T5 thực sự làm gì?

T5 được huấn luyện để sinh execution flow Explore/Experiment/Exploit dạng text. Checkpoint local là epoch 5. T8 group-test đạt corpus BLEU .2581, ROUGE-L F1 .2808 và chỉ 18 output khác nhau trên 8,303 mẫu. Vì vậy output hiện có giới hạn diversity và chưa chứng minh workflow thành công.

### 3. Vì sao không so BLEU trực tiếp với 0.7589?

Khác dataset, checkpoint/training protocol và cách split/evaluate. BLEU .7589 là kết quả paper; .2581 là T8 group-test artifact của nhóm. Không được gọi là reproduction hoặc so sánh ngang hàng.

### 4. CAPEC 87/100 có đáng tin không?

Đó là top-1 trên benchmark dùng CVE2CAPEC làm nhãn trong khi candidate cũng phụ thuộc CWE→CAPEC, nên có circular-label bias. Independent set 21 case cho kết quả thấp hơn và coverage 12/21. Cần thêm đánh giá độc lập.

### 5. Hệ thống có sinh exploit chạy được không?

Không tuyên bố như vậy. T5 sinh workflow dạng text. Repo có thể fetch và hiển thị một số PoC reference từ ExploitDB với source/hash; không tự thực thi. Lab cve-001 là toy vulnerable/patched fixture, không phải khai thác một CVE thực.

### 6. Paper có SBERT retrieval, repo đã làm chưa?

Có implementation SBERT mapping và fetch code opt-in; có một live fetch smoke EDB-46000. Chưa có benchmark retrieval đầy đủ trên corpus, nên stage này PARTIAL.

### 7. Có đủ 20 CVE và 3 chuyên gia đánh giá chưa?

Chưa có scores. Repo mới chuẩn bị forms/candidate package. Không dùng số 86.9%, 4.3/5 hay 4.4/5 của paper làm kết quả nhóm.

### 8. Vì sao kết quả T5 thấp và lặp?

Phân tích hiện có cho thấy target thiếu đa dạng, chỉ 176 CAPEC có flow; 14.2% target rỗng, và test output collapse còn 18 văn bản khác nhau. Cần cải thiện diversity/data design trên development split và sau đó chạy protocol mới; không tuning fixed test.

### 9. Demo PASS có chứng minh T5 workflow đúng không?

Không. PASS artifact của cve-001 là validator trên toy lab với marker cố định; frozen demo khác có SIMULATED verdict. Cả hai đều không xác thực generated T5 flow.

### 10. Cần làm gì tiếp để tiến gần paper?

Tạo và version hóa full dataset snapshot; xử lý missing-CWE mapping; mở rộng independent CAPEC evaluation; khắc phục target collapse; chạy FLAN-T5 BASE và SBERT retrieval theo protocol mới; hoàn tất reviewer package với 3 chuyên gia; và bổ sung checkpoint/context provenance trong GUI.
