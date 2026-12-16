# Sai lệch so với paper Vuln2Action

**Nguồn chuẩn:** PDF “Vuln2Action: An LLM-based framework for generating vulnerability reproduction steps and mapping exploits”, Shalini Kumari và Geeta Yadav, *Journal of Information Security and Applications* 99 (2026), 104420. Đối chiếu theo số trang PDF.

## Kết luận hiện tại

Repo hiện thực được nhiều khối phương pháp, nhưng chưa tái hiện paper. Rubric coverage implementation tại `reports/execution/paper-alignment-matrix.md` là **47.7/100**, chỉ là điểm coverage theo trọng số do nhóm khai báo; không phải tỷ lệ scientific reproduction.

## Đã hiện thực một phần

- NVD/CWE/CAPEC/ExploitDB connectors và dataset builder; có chế độ chọn 114,560 CVE lịch sử, nhưng full dataset không có trong checkout hiện tại. Checkout có fixture 3 CVE.
- TF-IDF và Word2Vec với cosine cho chọn CAPEC. Kết quả 87/100 và 86/100 thuộc benchmark có circular label. Bộ độc lập 21 mẫu có coverage 12/21, accuracy TF-IDF 0.3333, Word2Vec 0.1905; không tương đương protocol hai người đánh giá 100 mẫu trong paper.
- T5 dataset/training/inference/evaluation và checkpoint local epoch 5. T8 test theo nhóm: 8,303 mẫu, sentence BLEU 0.1640, corpus BLEU 0.2581, ROUGE-L F1 0.2808, chỉ 18 output khác nhau. Đây là kết quả nhóm, không so trực tiếp với Table 5.
- Mapping technique sang ExploitDB description và stage-2 training/evaluation có code/artifact, nhưng task khác paper Table 5.
- SBERT mapping và fetch PoC có implementation. Một file EDB-46000 đã được fetch smoke, kèm source/hash. Chưa đánh giá retrieval trên corpus; không gọi §2.4 hoàn tất.
- Flask GUI/API tách `reference_flow` và `generated_flow`; PoC chỉ hiển thị dạng text không tin cậy, không tự thực thi. Checkpoint provenance chưa được hiển thị đầy đủ.
- Lab cve-001 là toy fixture vulnerable/patched. Artifact PASS có phạm vi validator cố định; artifact demo freeze riêng có verdict SIMULATED.

## Kết quả không được tuyên bố là reproduction

- Paper Table 5: T5 BLEU 0.7589; FLAN-T5 BLEU 0.6813. Repo chưa có run FLAN-T5 BASE tương đương.
- Paper Table 6: correctness 86.9%, completeness 4.3/5, clarity 4.4/5 từ 20 CVE/3 chuyên gia. Repo chưa có reviewer scores.
- Có supplementary automated LLM-judge trên 20 T5 cases, chỉ chấm text; human evaluation vẫn **NOT EVALUATED (N=0)**. Kết quả tự động này không thay thế đánh giá chuyên gia hoặc Table 6; xem `reports/llm-judge-evaluation/report.md`.
- Paper resource numbers đo trên A100: 2.67 giây/20 vulnerability, CPU resident memory khoảng 1609 MB, GPU peak khoảng 1773 MB. Kết quả CPU local không so sánh được.
- Validation BLEU 0.4802 có 11,083/11,089 target overlap train; đó là leakage, không phải generalization.
- Word2Vec similarity ví dụ 0.9124 là similarity, không phải accuracy.

## Chỗ paper có diễn đạt không hoàn toàn nhất quán

Trang 2 và phần limitations trang 12 nhấn mạnh execution flow là abstraction dạng văn bản, không phải exploit có thể chạy và không có validation thành công trong sandbox. Phần contribution trang 3 nói rộng hơn về exploit scripts, còn §2.4 trang 7 mô tả truy xuất code PoC. Vì vậy repo phân biệt rõ text workflow, PoC reference được truy xuất, và lab toy riêng; tuyệt đối không tự động chạy code từ ExploitDB.

## Gaps ưu tiên

1. Full dataset snapshot và provenance/version hashes trong checkout/repro package.
2. CAPEC inference khi CVE không có CWE.
3. Đánh giá độc lập CAPEC đủ 100 mẫu và consensus thật.
4. Khắc phục target repetition/collapse trước khi retrain; chạy fixed test không dùng để tuning.
5. Paper-aligned stage-2 + SBERT retrieval evaluation.
6. FLAN-T5 BASE, resource measurement và human eval 20×3 reviewers.
7. Hiển thị checkpoint ID/hash và nguồn context trong GUI; tích hợp generation context có provenance.

Xem ma trận cho từng trang, file, artifact, test, mức độ và điểm số; xem roadmap để biết thứ tự thực hiện.
