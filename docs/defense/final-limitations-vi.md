# Limitations hiện tại — Vuln2Action-Lab

1. Checkout hiện tại chỉ chứa fixture 3 CVE; snapshot paper-scale 114,560 CVE được tạo/giữ ngoài Git. Kết quả snapshot không được xem là dữ liệu hiện diện trong checkout.
2. Local CVE2CAPEC benchmark chia sẻ quan hệ dùng để sinh candidate; số 87/100 và 86/100 có circularity. Bộ độc lập chỉ có 21 case, coverage 12/21; accuracy thấp và chưa có consensus của hai reviewer.
3. Flow dataset hiện ghi nhận 55,420 train/validation rows và 176 CAPEC có flow, nhỏ hơn đáng kể so với catalog paper. T8 fixed test có corpus BLEU .2581, ROUGE-L F1 .2808 và 18 prediction khác nhau trên 8,303 mẫu: repetition/mode collapse nghiêm trọng.
4. Validation BLEU .4802 bị leakage target ở 11,083/11,089 mẫu; không dùng làm generalization claim.
5. Checkpoint local là epoch 5, không phải 50 epochs. Có weights không đồng nghĩa đã kiểm tra inference trong phiên audit này.
6. Stage 2 score .2817 và CAPEC-conditioned/hybrid scores dùng task/protocol riêng; không so trực tiếp với Table 5 BLEU .7589.
7. Chưa có run FLAN-T5 BASE paper-aligned; chưa đo resource tương đương A100.
8. SBERT/PoC code retrieval mới có một live fetch smoke với source/hash; chưa benchmark threshold, precision/recall, candidate recall hoặc coverage trên corpus.
9. Human evaluation forms có nhưng chưa có reviewer scores; chưa đạt paper's 20 CVEs × 3 experts hay Table 6.
10. GUI có thể nạp checkpoint mặc định và gọi T5, nhưng inference chưa được xác minh trong audit; generation truyền context rỗng, checkpoint identity/hash chưa hiển thị đầy đủ, và generated flow chưa được validator lab xác nhận.
11. Research GUI/pipeline và guarded lab executor là hai track; retrieved code không tự động vào executor. Đây là giới hạn tích hợp có chủ đích về an toàn.
12. Toy lab cve-001 chỉ kiểm tra fixture vulnerable/patched với validator cố định; không chứng minh khai thác CVE bên ngoài.
13. Paper có cách diễn đạt không thống nhất giữa generated exploit scripts và textual non-executable workflow. Repo chọn cách trình bày an toàn: workflow text + PoC reference, không tự thực thi.
14. Test suite/CI không bao phủ chất lượng khoa học của model. Test pass không đồng nghĩa kết quả paper được tái lập.
