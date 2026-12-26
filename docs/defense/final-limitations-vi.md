# Limitations hiện tại — Vuln2Action-Lab

1. Checkout hiện tại chỉ chứa fixture 3 CVE; snapshot paper-scale 114,560 CVE được tạo/giữ ngoài Git. Kết quả snapshot không được xem là dữ liệu hiện diện trong checkout.
2. Local CVE2CAPEC benchmark chia sẻ quan hệ dùng để sinh candidate; số 87/100 và 86/100 có circularity. Bộ độc lập chỉ có 21 case, coverage 12/21; accuracy thấp và chưa có consensus của hai reviewer.
3. Flow dataset local có 55,420 CVE rows và 176 CAPEC có flow, nhỏ hơn đáng kể so với catalog paper. T8 fixed test có corpus BLEU .2581, ROUGE-L F1 .2808; test có 17 target flow (mỗi CAPEC một target), còn model sinh 18 output khác nhau. Tỷ lệ unique theo CVE không tự chứng minh model collapse, nhưng output tập trung cao ở một số CAPEC và overlap văn bản với reference còn yếu. Xem `reports/execution/item-2-collapse-analysis.md`.
4. Validation BLEU .4802 bị leakage target ở 11,083/11,089 mẫu; không dùng làm generalization claim.
5. Checkpoint local là epoch 5, không phải 50 epochs. Có weights không đồng nghĩa đã kiểm tra inference trong phiên audit này.
6. Stage 2 v2 seed 46 đạt BLEU .1605 / ROUGE-L .2259 (dưới baseline đa số .5708/.6055; 15 output / 17 reference; 744/2.112 output thiếu phase Exploit); bản seed 43 cũ đạt .2817/.3711. Stage 2 và CAPEC-conditioned/hybrid dùng task/protocol riêng; không so trực tiếp với Table 5 BLEU .7589.
7. FLAN-T5-base đã train xong trên T8 (5 epoch; checkpoint đã verify; dataset train output ready), eval kernel đang QUEUED, chưa có kết quả. Đã đo riêng đường rule-based trên 20 CVE pilot, 3 lượt; phép đo này không bao gồm T5/lab và không tương đương A100.
8. SBERT/PoC code retrieval mới có một live fetch smoke với source/hash; chưa benchmark threshold, precision/recall, candidate recall hoặc coverage trên corpus.
9. Human evaluation package có parser và form, nhưng chưa có reviewer scores (N=0); chưa đạt paper's 20 CVEs × 3 experts hay Table 6.
10. GUI/API có checkpoint ID, SHA-256 weight hash (nếu weights có sẵn), provenance status và input protocol. Với checkpoint Stage 1 đã audit, model nhận CVE description; CAPEC context được giữ riêng và không được giả là conditioning. Hash không bao phủ toàn thư mục checkpoint. Inference trên checkpoint trong phiên này chưa chạy và generated flow chưa được validator lab xác nhận.
11. Research GUI/pipeline và guarded lab executor là hai track; retrieved code không tự động vào executor. Đây là giới hạn tích hợp có chủ đích về an toàn.
12. Toy lab cve-001 chỉ kiểm tra fixture vulnerable/patched với validator cố định; không chứng minh khai thác CVE bên ngoài.
13. Paper có cách diễn đạt không thống nhất giữa generated exploit scripts và textual non-executable workflow. Repo chọn cách trình bày an toàn: workflow text + reference template/PoC read-only có nhãn `NOT_EXECUTED`/`STATIC_ONLY`, không tự thực thi trên CVE thật. Hai probe chỉ chạy trên mini-lab tổng hợp localhost, không chứng minh CVE thật khai thác được.
14. Test suite/CI không bao phủ chất lượng khoa học của model. Test pass không đồng nghĩa kết quả paper được tái lập.
15. C? supplementary automated LLM-judge ??nh gi? text c?a 20 T5 cases qua ba pass c?a c?ng m?t judge model; ??y ch? l? t?n hi?u th?m d?, kh?ng ph?i ??nh gi? con ng??i ho?c chuy?n gia. Human evaluation v?n **NOT EVALUATED (N=0)**; xem `reports/llm-judge-evaluation/report.md`.

## Evidence sprint status ? 2026-12-15

SBERT benchmark v? full-dataset audit hi?n c? harness/report nh?ng b? BLOCKED v? thi?u ExploitDB/NVD/CVE2CAPEC snapshot v? local SBERT model. Missing-CWE CAPEC inference ?? ???c th?m d?ng opt-in, nh?ng ch? test b?ng fixture t?ng h?p; ch?t l??ng tr?n full data ch?a ???c ??nh gi?. FLAN-T5-base ch? ???c chu?n b? th?nh notebook, ch?a ch?y. Human evaluation v?n NOT EVALUATED, N=0. Xem `reports/execution/evidence-sprint-report.md`.
