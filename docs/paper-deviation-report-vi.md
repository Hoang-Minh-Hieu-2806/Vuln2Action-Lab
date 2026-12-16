# Sai lệch so với paper Vuln2Action

**Nguồn chuẩn:** PDF “Vuln2Action: An LLM-based framework for generating vulnerability reproduction steps and mapping exploits”, Shalini Kumari và Geeta Yadav, *Journal of Information Security and Applications* 99 (2026), 104420. Đối chiếu theo số trang PDF.

## Kết luận hiện tại

Repo hiện thực được nhiều khối phương pháp, nhưng chưa tái hiện paper. Rubric coverage implementation tại `reports/execution/paper-alignment-matrix.md` là **47.7/100**, chỉ là điểm coverage theo trọng số do nhóm khai báo; không phải tỷ lệ scientific reproduction.

## Đã hiện thực một phần

- NVD/CWE/CAPEC/ExploitDB connectors và dataset builder; có chế độ chọn 114,560 CVE lịch sử, nhưng full dataset không có trong checkout hiện tại. Checkout có fixture 3 CVE.
- TF-IDF và Word2Vec với cosine cho chọn CAPEC. Kết quả 87/100 và 86/100 thuộc benchmark có circular label. Bộ độc lập 21 mẫu có coverage 12/21, accuracy TF-IDF 0.3333, Word2Vec 0.1905; không tương đương protocol hai người đánh giá 100 mẫu trong paper.
- T5 dataset/training/inference/evaluation và checkpoint local epoch 5. T8 test theo nhóm: 8,303 mẫu, sentence BLEU 0.1640, corpus BLEU 0.2581, ROUGE-L F1 0.2808, chỉ 18 output khác nhau. Đây là kết quả nhóm, không so trực tiếp với Table 5.
- Mapping technique sang ExploitDB description và stage-2 training/evaluation có code/artifact, nhưng task khác paper Table 5.
- SBERT mapping và fetch PoC có implementation. Một file EDB-46000 đã được fetch smoke, kèm source/hash. Harness benchmark có split CVE cố định và test, nhưng BLOCKED vì thiếu ExploitDB CSV/metadata và local SBERT model; không gọi §2.4 hoàn tất.
- Flask GUI/API tách `reference_flow` và `generated_flow`; PoC chỉ hiển thị dạng text không tin cậy, không tự thực thi. GUI/API có checkpoint ID, weight hash/status và protocol; hash chưa bao phủ tokenizer/config/toàn thư mục.
- Lab cve-001 là toy fixture vulnerable/patched. Artifact PASS có phạm vi validator cố định; artifact demo freeze riêng có verdict SIMULATED.

## Kết quả không được tuyên bố là reproduction

- Paper Table 5: T5 BLEU 0.7589; FLAN-T5 BLEU 0.6813. Repo chưa có run FLAN-T5 BASE tương đương.
- Paper Table 6: correctness 86.9%, completeness 4.3/5, clarity 4.4/5 t? 20 CVE/3 chuy?n gia. Repo ch?a c? reviewer scores; parser ch? x?c nh?n v? t?ng h?p score sheet th?t khi c?.
- C? supplementary automated LLM-judge tr?n 20 T5 cases, ch? ch?m text; human evaluation v?n **NOT EVALUATED (N=0)**. K?t qu? t? ??ng n?y kh?ng thay th? ??nh gi? chuy?n gia ho?c Table 6; xem `reports/llm-judge-evaluation/report.md`.
- Paper resource numbers ?o tr?n A100: 2.67 gi?y/20 vulnerability, CPU resident memory kho?ng 1609 MB, GPU peak kho?ng 1773 MB. Local rule-based CPU ?o 20 CVE ? 3 l??t nh?ng kh?ng bao g?m T5/lab v? kh?ng so s?nh ???c v?i A100.
- Validation BLEU 0.4802 có 11,083/11,089 target overlap train; đó là leakage, không phải generalization.
- Word2Vec similarity ví dụ 0.9124 là similarity, không phải accuracy.

## Chỗ paper có diễn đạt không hoàn toàn nhất quán

Trang 2 và phần limitations trang 12 nhấn mạnh execution flow là abstraction dạng văn bản, không phải exploit có thể chạy và không có validation thành công trong sandbox. Phần contribution trang 3 nói rộng hơn về exploit scripts, còn §2.4 trang 7 mô tả truy xuất code PoC. Vì vậy repo phân biệt rõ text workflow, PoC reference được truy xuất, và lab toy riêng; tuyệt đối không tự động chạy code từ ExploitDB.

## Gaps ưu tiên

1. Full dataset snapshot và provenance/version hashes trong checkout/repro package.
2. Đánh giá chất lượng trên full data cho opt-in CAPEC similarity candidates khi CVE không có CWE; hiện mới có logic/test fixture.
3. Đánh giá độc lập CAPEC đủ 100 mẫu và consensus thật.
4. Khắc phục target repetition/collapse trước khi retrain; chạy fixed test không dùng để tuning.
5. Paper-aligned stage-2 + SBERT retrieval evaluation.
6. Chạy FLAN-T5 BASE theo notebook đã chuẩn bị; thu thập human eval thật từ 3 reviewers. A100-equivalent resource measurement vẫn cần môi trường phù hợp.
7. Mở rộng checkpoint hash manifest sang tokenizer/config/toàn thư mục; giữ provenance context rõ ràng trong GUI.

Xem ma trận cho từng trang, file, artifact, test, mức độ và điểm số; xem roadmap để biết thứ tự thực hiện.
