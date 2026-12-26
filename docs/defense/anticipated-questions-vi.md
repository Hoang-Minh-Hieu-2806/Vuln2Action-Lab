# Câu hỏi dự kiến khi bảo vệ

### 1. Đồ án tái hiện paper được bao nhiêu phần trăm?

Theo rubric coverage implementation đã công khai trong `reports/execution/paper-alignment-matrix.md`, điểm là 52,3/100 (57,5/110). Đây là estimate có trọng số cho code, artifacts và evaluation coverage; không phải phần trăm scientific reproduction. Stage 2 implementation đã COMPLETE nhưng kết quả thực nghiệm thấp hơn baseline; các kết quả chính chưa khớp protocol paper.

### 2. T5 thực sự làm gì?

T5 được huấn luyện để sinh execution flow Explore/Experiment/Exploit dạng text. Checkpoint local là epoch 5. T8 group-test đạt corpus BLEU .2581, ROUGE-L F1 .2808 và chỉ 18 output khác nhau trên 8,303 mẫu. Vì vậy output hiện có giới hạn diversity và chưa chứng minh workflow thành công.

### 3. Vì sao không so BLEU trực tiếp với 0.7589?

Khác dataset, checkpoint/training protocol và cách split/evaluate. BLEU .7589 là kết quả paper; .2581 là T8 group-test artifact của nhóm. Không được gọi là reproduction hoặc so sánh ngang hàng.

### 4. CAPEC 87/100 có đáng tin không?

Đó là top-1 trên benchmark dùng CVE2CAPEC làm nhãn trong khi candidate cũng phụ thuộc CWE→CAPEC, nên có circular-label bias. Independent set 21 case cho kết quả thấp hơn và coverage 12/21. Cần thêm đánh giá độc lập.

### 5. Hệ thống có sinh exploit chạy được không?

Không tuyên bố như vậy. T5 sinh workflow dạng text. Repo có thể fetch và hiển thị một số PoC reference từ ExploitDB với source/hash; không tự thực thi. Với 3 CVE test T8, repo đã sinh reference template/PoC read-only có nhãn `GENERATED_TEMPLATE`/`NOT_EXECUTED`/`STATIC_ONLY` trong `artifacts/test-poc-demo/`. Hai probe chỉ chạy trên mini-lab tổng hợp localhost (`SYNTHETIC_MINI_LAB`, `real_cve_reproduced: false`), không phải exploit chạy được cho CVE thật. Lab cve-001 là toy vulnerable/patched fixture, không phải khai thác một CVE thực.

### 6. Paper có SBERT retrieval, repo đã làm chưa?

Có implementation SBERT mapping và fetch code opt-in; có một live fetch smoke EDB-46000. Benchmark harness đã có nhưng đang BLOCKED vì thiếu ExploitDB metadata và local SBERT model; stage này PARTIAL.

### 7. Có đủ 20 CVE và 3 chuyên gia đánh giá chưa?

Chưa có scores (N=0). Repo có form và parser để kiểm tra, tổng hợp score sheets thật khi reviewer hoàn thành. Không dùng số 86.9%, 4.3/5 hay 4.4/5 của paper làm kết quả nhóm.

### 8. Vì sao kết quả T5 thấp và lặp?

Phân tích hiện có cho thấy target thiếu đa dạng, chỉ 176 CAPEC có flow; 14.2% target rỗng, và test output collapse (Stage 1 T8: 18 văn bản khác nhau; Stage 2 v2 seed 46: 15 output cho 17 reference, 744/2.112 output thiếu phase Exploit; BLEU 0,1605 / ROUGE-L 0,2259 dưới baseline 0,5708/0,6055). Cần cải thiện diversity/data design trên development split và sau đó chạy protocol mới; không tuning fixed test.

### 9. Demo PASS có chứng minh T5 workflow đúng không?

Không. PASS artifact của cve-001 là validator trên toy lab với marker cố định; frozen demo khác có SIMULATED verdict. Cả hai đều không xác thực generated T5 flow.

### 10. Cần làm gì tiếp để tiến gần paper?

Tạo và version hóa full dataset snapshot; đánh giá missing-CWE similarity candidates trên dữ liệu thật; mở rộng independent CAPEC evaluation; khắc phục target collapse; hoàn tất eval FLAN-T5-base (train đã xong, eval đang QUEUED) và benchmark SBERT theo protocol paper khi đủ dữ liệu/model; thu thập review thật từ 3 chuyên gia; mở rộng checkpoint manifest sang tokenizer/config/toàn thư mục.
