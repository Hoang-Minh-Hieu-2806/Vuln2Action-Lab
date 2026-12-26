# Vuln2Action-Lab: pipeline phòng thủ hỗ trợ tái hiện lỗ hổng từ CTI bằng T5 (bản báo cáo đồ án)

> Trạng thái: bản làm việc, phiên bản 2 (đã sửa theo đối chiếu với artifact). Mọi số liệu đều có nguồn ở bảng mục 0. Chưa chạy lại thí nghiệm.

## Tóm tắt

Đồ án xây dựng Vuln2Action-Lab, một pipeline phòng thủ lấy cảm hứng từ Vuln2Action (Kumari & Yadav, JISA 99 (2026) 104420). Pipeline đi từ mô tả CVE đến chuỗi bước Explore/Experiment/Exploit, rồi ánh xạ các bước sang mô tả ExploitDB.

Đồ án **không sinh exploit hoặc PoC chạy được và không thực thi mã khai thác**. Phần mã chỉ là reference template tĩnh do template generator tạo (`GENERATED_TEMPLATE`), nhãn `NOT_EXECUTED`/`STATIC_ONLY`, mặc định loopback, không có payload phá hoại. Đồ án có một module truy xuất mã ExploitDB, mặc định tắt; đã thử truy xuất một bản ghi để kiểm tra đường dẫn, lưu vào cache không commit, và không chạy mã.

Kết quả chính, đều thấp hơn paper:

- CAPEC Top-1: Word2Vec 87/100 trên bộ 100 CVE (paper 89/100). Bộ này có nhãn vòng tròn nên không dùng làm bằng chứng xếp hạng. Trên bộ độc lập 21 trường hợp: TF-IDF 0,3333, Word2Vec 0,1905.
- T5 Stage 1 (sinh luồng): BLEU sentence 0,1640 trên 8.303 CVE thuộc test nhóm (5 epoch, không trùng nhóm train/validation). Kết quả seed 45 (BLEU 0,1080, 30 epoch) có trạng thái **provenance chưa xác minh**, không dùng làm bằng chứng test.
- T5 Stage 2 (trên mô tả ExploitDB): bản v2 paper-aligned (target `target_exploit_flow`, seed 46, 2.112 test) đạt BLEU **0,1605** / ROUGE-L **0,2259**; chỉ 15 output khác nhau, 17 reference, 0 exact match, và **thấp hơn baseline đa số** (BLEU 0,5708 / ROUGE-L 0,6055). Bản seed 43 cũ (`target_exploit_techniques`, 10.117 test) đạt BLEU 0,2817 / ROUGE-L 0,3711, cũng thấp hơn baseline 0,5459/0,5863. Khác task với Stage 1; không dùng để tuyên bố chất lượng.
- Đánh giá con người: chưa thực hiện (N=0 reviewer).

Paper báo cáo BLEU 0,7589. Đồ án không đạt được con số này và không tái tạo đầy đủ paper.

## 0. Bảng đối chiếu số liệu với nguồn

| Số trong báo cáo | Giá trị | File nguồn đã mở | Trạng thái |
|---|---|---|---|
| T8 test nhóm, BLEU sentence | 0,1640 | `data/external/t8_full_eval_output/t5_group_split_test_eval/metrics.json` (8.303 rows, BLEU 0,16401494, corpus 0,25805450, ROUGE-L F1 0,28085) | Số khớp. `metrics.json` ghi `split: validation` (nhãn lịch sử). Đã đối chiếu lại: 8.303/8.303 dòng `predictions.jsonl` join với `split_assignments.jsonl` đều thuộc test, 0 thuộc train/validation (`reports/execution/t8-test-per-group-analysis.json`) |
| Stage 1 resume, epoch 6, validation có leakage | BLEU 0,4802; ROUGE-L F1 0,5659 | `docs/t5-stage1-final-vi.md` (artifact `data/external/resume_cp3465/`) | Observed validation. Leakage 11.083/11.089 target. Không dùng làm generalization |
| Stage 1 resume, seed 44 | BLEU 0,1390; ROUGE-L F1 0,2563; 5.352 rows | `data/external/t5_stage1_resume_eval_output/t5_stage1_resume_test_eval/metrics.json` | Số khớp. `metrics.json` ghi `split: validation` |
| Stage 1 epoch 30, seed 45 | BLEU 0,1080; ROUGE-L F1 0,2601; 1.549 rows | `data/external/t5_stage1_resume6_eval_output/metrics.json` và `reports/demo-readiness/02-seed45-provenance-investigation.md` | Số khớp. **PROVENANCE_UNVERIFIED**: metrics ghi `validation`, không có manifest đánh giá và danh sách nguồn. Không gọi là test |
| Checkpoint epoch 30 (weight SHA-256) | `cc0619fe…dab9` | `artifacts/model-generated/resume6-cve-2021-44228-p3.3/artifact_manifest.json` | Khớp. Hash trọng số, chưa phải kiểm tra suy luận |
| T8 rescore bằng scorer dùng chung với FLAN | Sentence BLEU 0,1650; corpus BLEU 0,2601; ROUGE-L F1 0,2773; 8.303 rows | `reports/execution/t8-t5-rescore-metrics-20261225.json` | Chạy lại trên đúng 8.303 prediction test; hash `metrics.json`/`predictions.jsonl`/`eval_status.json` khớp `eval_manifest.json` sau khi chuẩn hóa LF (bản tải về bị CRLF). Dùng bộ số này khi so trực tiếp với FLAN-T5; bảng T8 phía trên giữ scorer `evaluate_t5.py` (sacrebleu + rouge_score) | 
| Stage 2 v2 test seed 46 (chính) | BLEU 0,1605; ROUGE-L F1 0,2259; 2.112 rows | `reports/execution/stage2-v2-eval-metrics.json`, `stage2-v2-eval-manifest.json`, `stage2-v2-test-metrics-breakdown.json`, `stage2-v2-eval-report-2026-12-25.md` | Hash metrics/predictions/eval_status khớp manifest raw bytes; 2.112/2.112 prediction thuộc test seed 46 (`GROUP_DISJOINT`; 51.299 / 2.009 / 2.112); baseline đa số BLEU 0,5708 / ROUGE-L 0,6055 cao hơn model; 15 output / 17 reference, 0 exact match; 744 prediction thiếu phase Exploit. Checkpoint `1ec41a66…d111`, epoch 5, train_loss 1,4029 | 
| Stage 2 test seed 43 (lịch sử) | BLEU 0,2817; ROUGE-L F1 0,3711; 10.117 rows | `data/external/t5_stage2_full_eval_output/t5_stage2_test_eval/metrics.json`; `docs/evaluation/t5-stage2-protocol.md`; `reports/execution/stage2-numeric-evaluation-2026-12-24.md` | Hash `predictions.jsonl`, `metrics.json`, `eval_status.json` khớp manifest sau khi bỏ CR của Windows. Đã tải `ttalgies/v2a-stage2-split` (`data/external/stage2_split_kaggle/`): hash `split_manifest.json` = `ebd8adea…`; 44.684 / 619 / 10.117 CVE; `GROUP_DISJOINT`, 0 overlap train/val/test; 10.117/10.117 dự đoán thuộc test, 0 thuộc train/validation. Metrics ghi `split: validation` (nhãn lịch sử). Chẩn đoán thêm: 32 output / 13 reference, 0 exact match, baseline đa số BLEU 0,5459 / ROUGE-L 0,5863 cao hơn model; Exploit-phase BLEU 0,0159 / ROUGE-L 0,0626 |
| CAPEC 100 CVE | TF-IDF 86/100; Word2Vec 87/100 | `docs/capec-selection-report-vi.md` | Khớp. Nhãn vòng tròn (CVE2CAPEC) |
| CAPEC bộ độc lập 21 | TF-IDF 0,3333; Word2Vec 0,1905; coverage 12/21 | `reports/execution/paper-alignment-matrix.md` | Khớp, không chạy lại trong lượt này |
| SBERT mapping mean cosine | 0,5098 | `docs/evaluation/t5-stage2-protocol.md` | Khớp. Chỉ mô tả + `file_path` |
| W2V mapping technique → ExploitDB | 665 technique, 45.538 mô tả, cosine TB 0,8907 | `docs/stage2-exploit-mapping-report-vi.md` | Khớp. Chỉ metadata |
| Truy xuất mã ExploitDB | 1 bản ghi (EDB-46000), SHA-256 `39863f3b…b731`, không chạy | `reports/execution/exploitdb-code-retrieval-report.md` | Khớp. Cache `data/raw/exploitdb_code_cache/` gitignore |
| Đánh giá con người | N=0 reviewer | `reports/execution/human-evaluation-status-20261215.md` | NOT EVALUATED |
| Coverage implementation | 52,3/100 | `reports/execution/paper-alignment-matrix.md` | Trọng số tự khai báo; Stage 2 implementation COMPLETE có direct evidence nhưng metric thấp hơn baseline; không phải tỉ lệ tái tạo khoa học |

**Kiểm thử:** full pytest sau khi hoàn tất Stage-2 v2 và bổ sung test: **1000 passed, 6 skipped** (1 warning `PermissionError` khi ghi cache pytest trên Windows, không phải lỗi logic). Lệnh: `python -m pytest -q --basetemp "$env:TEMP\v2a-pytest-full4"`.

## 1. Giới thiệu

Paper nêu rằng chỉ khoảng 0,4% CVE trong NVD có exploit công khai trên Exploit-DB trong giai đoạn 2010 đến tháng 5/2025. Đồ án giữ động cơ đó nhưng thu hẹp mục tiêu: hỗ trợ người phòng thủ và pentester hiểu luồng tấn công từ CTI có sẵn, trong lab cô lập, và báo cáo trung thực những gì đã đo được.

Đóng góp của đồ án:

1. Pipeline có bằng chứng cho từng bước: dữ liệu, ánh xạ CAPEC, sinh luồng T5, ánh xạ ExploitDB metadata và giao diện demo.
2. Đánh giá CAPEC trên hai bộ: bộ 100 CVE có nhãn vòng tròn và bộ độc lập 21 trường hợp. Kết quả đảo chiều giữa hai bộ, và đồ án báo cáo cả hai.
3. Nhãn nguồn rõ ràng trên giao diện và artifact: "observed generated – chưa validated", reference-only, và trạng thái provenance.

## 2. Phạm vi và ràng buộc an toàn

- **Không sinh exploit hoặc PoC chạy được; không thực thi mã khai thác.** Mô hình sinh văn bản luồng ở mức trừu tượng. Mã sinh ra chỉ là template tham chiếu tĩnh (`GENERATED_TEMPLATE`), nhãn `NOT_EXECUTED`/`STATIC_ONLY`, mặc định `127.0.0.1:8080`.
- **Mapping mặc định chỉ dùng metadata** (mô tả và `file_path`). Module `--fetch-code` mặc định tắt. Đã có một lần truy xuất thử (EDB-46000) để kiểm tra đường dẫn và hash; nội dung chỉ lưu trong cache không commit và **không được chạy**.
- **GUI** ở chế độ mặc định là reference-only: hiển thị luồng tham chiếu và sinh thêm PoC draft/exploit code dạng template tĩnh `NOT_EXECUTED` suy ra từ mô tả CVE (không gọi T5, không chạy lab). Các đoạn mã ExploitDB thô không được render trong HTML. Lỗi trước đây cho phép API trả về mọi PoC trong cache đã được sửa và commit.
- **Executor** chỉ chạy argv từ manifest trên localhost, trong lab `cve-001`. Validator chỉ kiểm tra marker cố định, nên đây là bằng chứng provenance, không phải bằng chứng workflow sinh đúng payload.
- Mã khai thác cục bộ không được đưa lên Kaggle hoặc bằng chứng công khai.

Paper cũng thừa nhận rằng đầu ra exploit sinh tự động có thể gây hiểu nhầm về khả năng khai thác. Đồ án coi giới hạn này là có chủ ý.

## 3. Các công trình liên quan (tóm tắt)

Paper so sánh với AppPatch, Kanakogi et al. (ánh xạ CVE sang CAPEC bằng TF-IDF, USE, SBERT), VulnKG, ThreatMiner, VulBERTa, Cyber-All-Intel, CTIbench và VulDB. Đồ án dùng lại ý tưởng ánh xạ CVE-CWE-CAPEC và đánh giá bằng BLEU/ROUGE, không sao chép số liệu hay trọng số của paper.

## 4. Phương pháp

### 4.1. Dữ liệu

| Thành phần | Nguồn | Ghi chú |
|---|---|---|
| CVE description | NVD 2.0 | Dùng nguyên văn |
| CVE → CWE | NVD | |
| CWE → CAPEC | MITRE `Related_Weakness` | |
| CAPEC flow | MITRE `Execution_Flow` | 176 CAPEC có flow trong bản hiện tại |
| CVE → CAPEC tham chiếu | Galeax/CVE2CAPEC | Nhãn tham chiếu, cùng nguồn với candidate nên circular |
| Nhãn độc lập | MITRE `Example_Instances` | Nhóm viết tiêu chí trích xuất, nhãn chép nguyên văn |
| ExploitDB | `files_exploits.csv` (metadata) | Không tải mã mặc định |

Snapshot 114.560 CVE nằm ở một bộ dữ liệu Kaggle riêng và không có trong Git. Repo chỉ lưu script xây dựng dữ liệu. Paper dùng khoảng 1.024 CAPEC; repo có catalog 615 CAPEC và 176 CAPEC có flow.

### 4.2. Chọn CAPEC từ CVE

Với mỗi CVE, hệ thống lấy các CWE liên quan, lấy các CAPEC thuộc CWE đó, rồi chọn CAPEC có cosine cao nhất. Hai cách biểu diễn được thử: TF-IDF và Word2Vec.

- Trên bộ 100 CVE (`capec_eval_100`): TF-IDF 86/100, Word2Vec 87/100 (paper 89/100). Nhãn lấy từ CVE2CAPEC, cùng nguồn candidate, nên **circular**, không dùng làm bằng chứng xếp hạng. Trên toàn bộ 114.560 CVE, Word2Vec đạt 97,91% trên các CVE có reference (59,40% nếu tính cả CVE không có reference).
- Trên bộ độc lập 21 trường hợp (coverage 12/21): TF-IDF Top-1 đạt 0,3333, Word2Vec đạt 0,1905. Kết luận đảo ngược so với bộ 100 CVE.

Kết luận hiện tại: đồ án chưa đủ bằng chứng để khẳng định phương pháp nào tốt hơn.

### 4.3. Sinh luồng bằng T5 (Stage 1)

Luồng gồm ba pha: Explore (thu thập thông tin), Experiment (thử kỹ thuật), Exploit (khai thác thành công). T5 nhận mô tả CVE và sinh luồng này. Cấu hình: `t5-base`, learning rate 5e-5 (một số run 2e-5), AdamW, cross-entropy, FP32, 2×T4.

Đồ án đã thử nhiều cấu hình, và các kết quả xấu được giữ lại để minh bạch:

- Run CVE-only 10 epoch (validation cũ): 25 prediction khác nhau trên 11.089 dòng, collapse; 11.083/11.089 target trùng train (`docs/t5-stage1-paper10-eval-vi.md`).
- Run mở rộng dataset 80.477 dòng với lịch 5 epoch: phân kỳ, BLEU 0,0158.
- LR 2e-5, 3 epoch: không cải thiện; các checkpoint có cùng SHA-256 trọng số.

### 4.4. Stage 2: ánh xạ technique sang mô tả ExploitDB và T5 trên mô tả

Stage 2 gồm hai phần:

- **Ánh xạ:** mỗi technique được ghép với mô tả ExploitDB gần nhất.
  - Word2Vec + cosine: 665 technique ánh xạ 100% sang 45.538 mô tả (1999–2023); cosine TB 0,8907. Đây là độ tương đồng văn bản, không đo chất lượng exploit.
  - SBERT (`all-MiniLM-L6-v2`), ngưỡng 0,0 đóng băng trước khi đánh giá: mean cosine 0,5098. Đầu ra gồm mô tả và `file_path`.
- **T5 trên mô tả — bản v2 paper-aligned (seed 46):** thêm `extract_techniques`/`row_techniques` giữ thứ tự phase/step, so TF-IDF vs Word2Vec trên 665 technique × 46.710 description (W2V cosine 0,8778 vs TF-IDF 0,1307; top-1 agreement 0,90%), thay technique bằng description trong `target_exploit_flow`, split group-disjoint seed 46 (51.299 / 2.009 / 2.112), train 5 epoch (`t5-base`, max 512/512, FP32; checkpoint SHA-256 `1ec41a66…d111`, train_loss 1,4029), chấm test đúng 1 lần. Kết quả test 2.112 dòng: **BLEU 0,1605 / ROUGE-L F1 0,2259** (corpus BLEU 0,1676), **thấp hơn baseline đa số** 0,5708/0,6055; 15 output khác nhau / 17 reference; 0 exact match; 744/2.112 output thiếu phase Exploit. Đây là task khác Stage 1 nên không so trực tiếp; không chứng minh chất lượng. Chi tiết: `reports/execution/stage2-v2-eval-report-2026-12-25.md`.
- **Bản seed 43 cũ (lịch sử):** T5 huấn luyện trên `target_exploit_techniques`, dừng sau 5 epoch, test 10.117 dòng: BLEU 0,2817 / ROUGE-L 0,3711. Chẩn đoán: 32 output / 13 reference, 0 exact match, baseline đa số 0,5459/0,5863 cao hơn model; phase Exploit 0,0159/0,0626. Không dùng bản cũ để thay thế kết quả v2; giữ làm lịch sử.

Paper còn bước truy xuất mã từ GitLab ExploitDB bằng SBERT (§2.4). Đồ án đã chạy benchmark retrieval mô tả metadata với nhãn yếu từ CVE code ExploitDB: 55.420 CVE, 46.710 mô tả, 6.740 CVE có nhãn; test 5.392 truy vấn. TF-IDF đạt MRR 0,7407 / Recall@1 0,6188, SBERT đạt 0,6886 / 0,5780, Word2Vec đạt 0,1021 / 0,0650. SBERT không vượt TF-IDF; nhãn không phải đánh giá chuyên gia độc lập. Benchmark không tải hay chạy mã exploit, và không đại diện cho độ thành công của PoC. Chi tiết/hash: `reports/execution/sbert-retrieval-benchmark.md`. §2.4 vẫn chỉ đạt mức một phần vì chưa benchmark truy xuất code/PoC theo protocol bài báo.

### 4.5. Phân chia train/validation/test và phân bố dữ liệu

Nguồn chuẩn cho tư cách thành viên của mỗi CVE là `data/external/t8_group_split/split_assignments.jsonl` (55.420 CVE, seed 42, ngưỡng gần trùng 0,85, `GROUP_DISJOINT`). Trường `split` bên trong `all_flows_slim.jsonl` là phân chia CVE cũ và **lệch 21.123 CVE** so với phân chia nhóm, nên không dùng để xác định tập test.

| Tập | CVE | CAPEC (nhãn flow) | Nhãn flow duy nhất | Nhãn chiếm nhiều nhất |
|---|---:|---:|---:|---|
| Train | 41.381 | 141 | 141 | CAPEC-592, 13,05% |
| Validation | 5.736 | 18 | 18 | CAPEC-71, 24,32% |
| Test (cố định, chấm một lần) | 8.303 | 17 | 17 | CAPEC-540, 35,07% |

Ý nghĩa: mỗi CAPEC chỉ có một flow tham chiếu, và nhóm CAPEC của test không xuất hiện trong train. Đây là đánh giá **zero-shot theo CAPEC**. Nó khó hơn chia ngẫu nhiên, và là lý do chính BLEU thấp. Sau khi join `predictions.jsonl` với assignment, 8.303/8.303 CVE đều thuộc test, 0 thuộc train hoặc validation.

Mẫu demo: chỉ lấy từ tập test đã xác minh (T8 seed 42). GUI mặc định nạp `evaluation/datasets/demo_t8_test.json` với ba mẫu test `CVE-2000-1205`, `CVE-1999-0022`, `CVE-2002-2305` (artifact tương ứng ở mục 5.5). File `evaluation/datasets/demo_seed45_test.json` (`CVE-2023-40299`, `CVE-2021-27780`) chỉ còn là dữ liệu seed 45 cũ: provenance chưa xác minh và khi đối chiếu T8 seed 42 thì **cả hai thuộc train**, nên không dùng làm mẫu test. `CVE-2021-44228` cũng không có trong bộ 55.420 dòng T8.

### 4.6. Giao diện

Giao diện Flask hiển thị CAPEC đã chọn (là ngữ cảnh tham chiếu, tách khỏi đầu vào Stage 1), luồng tham chiếu, luồng sinh từ checkpoint cục bộ, và PoC draft/exploit code reference dạng template tĩnh `NOT_EXECUTED` (kể cả CVE nhập tay). Nhãn trên giao diện:

- Luồng sinh: "observed generated – chưa validated".
- Demo cố định: SIMULATED/reference-only.
- Mẫu mặc định là ba CVE test T8 (`CVE-2000-1205`, `CVE-1999-0022`, `CVE-2002-2305`) từ `demo_t8_test.json`; badge hiển thị `T8 test (group-disjoint, seed 42)` (xem mục 5.5).
- Luồng sinh không được gán nhãn là kết quả đã kiểm chứng.
- Theo `reports/demo-readiness/03-documentation-consistency.md`: "T5 generation: NOT RUN / NOT VALIDATED" trong phiên kiểm tra đó. Không nói GUI đã chạy suy luận mới nếu chưa chạy lại.

## 5. Kết quả

Bảng dưới đây đặt số của repo cạnh paper. **Không số nào trong bảng là tương đương trực tiếp với paper.**

### 5.1. Ánh xạ CAPEC

| Thí nghiệm | Kết quả | Ghi chú |
|---|---|---|
| Bộ 100 CVE, TF-IDF / Word2Vec | 86/100 / 87/100 | Nhãn vòng tròn |
| Bộ độc lập 21 trường hợp, TF-IDF | Top-1 0,3333 (0,5833 trên case reachable) | Coverage 12/21 |
| Bộ độc lập 21 trường hợp, Word2Vec | Top-1 0,1905 | Coverage 12/21 |
| Paper | 89/100 | |

### 5.2. T5 Stage 1 (sinh luồng)

| Thí nghiệm | BLEU | ROUGE-L F1 | Số dòng | Trạng thái |
|---|---:|---:|---:|---|
| T8 nhóm, test (5 epoch, 2×T4) | 0,1640 (sentence); corpus 0,2581 | 0,2808 | 8.303 | Test nhóm đã đối chiếu: 8.303/8.303 dòng thuộc test trong `split_assignments.jsonl`; nhãn `validation` trong metrics là nhãn lịch sử |
| Resume, seed 44 (epoch 10) | 0,1390 | 0,2563 | 5.352 | Nhãn `validation` trong metrics; khác seed T8 |
| Resume, seed 45 (epoch 30) | 0,1080 | 0,2601 | 1.549 | **PROVENANCE_UNVERIFIED**, không dùng làm bằng chứng test |
| Resume, validation cũ (epoch 6) | 0,4802 | 0,5659 | 11.089 | Leakage 11.083/11.089; không dùng làm generalization |
| Run CVE-only 10 epoch (validation cũ) | 0,1640 | 0,2831 | 11.089 | Collapse về 25 prediction |
| Paper (Bảng 5) | 0,7589 | 0,7950 | — | Protocol khác |

Ghi chú về protocol:

- Kết quả CAPEC-conditioned (0,8594) và hybrid (0,7508) dùng đầu vào khác (CAPEC đã chọn), **không so trực tiếp** với 0,7589.
- Stage 2 v2 (0,1605 / 0,2259, seed 46; bản seed 43 cũ 0,2817 / 0,3711) là task khác và không so trực tiếp với Stage 1.

### 5.3. Đánh giá con người và LLM-judge

- **Đánh giá con người:** chưa có điểm (**NOT EVALUATED, N=0 reviewer**). Gói pilot 20 CVE test T8 đã sẵn sàng (`reports/human-evaluation/`, zip gửi reviewer `artifacts/human-eval/reviewer-packet-t8test-20-20261225.zip`) nhưng hiện không có người chấm. Không có 3 chuyên gia, không tái tạo Table 6 và không dùng con số 86,9% của paper.
- **LLM-judge (bổ sung, không phải người):** 3 pass của cùng một judge model trên 20 case text-only, 0 reviewer người (`reports/llm-judge-evaluation/report.md`). Điểm trung bình 1–5: Correctness 1,80; Completeness 1,68; Clarity 3,65; Technical consistency 1,78 (N=60 ratings/dimension; không có điểm 5). Đây là tín hiệu thăm dò, cùng model family, không ground truth, **NOT COMPARABLE** với Table 6 và không thay thế human evaluation. Cách nói an toàn: “supplementary automated LLM-judge; human reviewers: 0”.

### 5.4. Kết quả theo nhóm CAPEC, năm CVE và độ dài mô tả (tập test, 8.303 CVE)

Phân tích này chỉ dùng tập test cố định. Số tổng khớp báo cáo T8: BLEU sentence 0,164, ROUGE-L F1 0,2808. "Nhận đúng nhãn" nghĩa là flow dự đoán gần nhất với flow tham chiếu của CAPEC đó (ROUGE-L), không phải kiểm chứng exploit.

| Nhóm CAPEC | CVE | BLEU | ROUGE-L F1 | Nhận đúng nhãn | Tỷ lệ đủ 3 pha | Nhận xét |
|---|---:|---:|---:|---:|---:|---|
| CAPEC-588 | 2.138 | 0,4995 | 0,6037 | 95,8% | 61,7% | Nhóm làm tốt nhất |
| CAPEC-540 | 2.912 | 0,0709 | 0,1997 | 88,4% | 99,3% | Nhận đúng nhãn cao nhưng 58% đầu ra là một đoạn duy nhất |
| CAPEC-79 | 205 | 0,0657 | 0,1843 | 20,5% | 91,7% | Yếu |
| CAPEC-7 | 2.207 | 0,0242 | 0,1408 | 0,2% | 99,6% | Thất bại: 98,8% đầu ra là một đoạn duy nhất |
| CAPEC-459, -31, -50, -127, -20, -95 (6 nhóm) | 805 | 0,006–0,06 | 0,07–0,17 | 0–1% | 74–96% | Thất bại: không nhận đúng nhãn |

Theo năm CVE: năm 2008 (471 CVE) thấp nhất, BLEU 0,085 và nhận đúng nhãn 12,7%. Các năm 2016–2021 đạt nhận đúng nhãn 62–73%, nhưng BLEU vẫn chỉ 0,15–0,19. Năm 2022–2023 cũng thấp (nhận đúng nhãn 46–59%).

Theo độ dài mô tả CVE (tứ phân vị): mô tả ngắn nhất (≤22 từ) có BLEU 0,089, nhận đúng nhãn 28,8%; mô tả dài nhất (>49 từ) có BLEU 0,219, nhận đúng nhãn 75,6%. Mô tả càng đầy đủ, hệ thống càng dễ nhận đúng nhóm.

Kết luận theo nhóm: hệ thống hoạt động tương đối tốt với CAPEC-588 (BLEU 0,50, nhưng chỉ 61,7% đầu ra đủ 3 pha, nên chưa đạt chuẩn cấu trúc). Các CAPEC có ít CVE trong test không đánh giá được ổn định. Hệ thống thất bại với các CAPEC có mô tả chung hoặc ít mẫu, và với CVE mô tả ngắn. Với các nhóm thất bại, đầu ra không gợi ý đúng các bước để khai thác, nên không được dùng làm hướng dẫn.

Nguồn: `reports/execution/t8-test-per-group-analysis.json` (chỉ có điểm số và thống kê, không có nội dung khai thác).

### 5.5. Mẫu demo (chỉ từ tập test)

Ba CVE dưới đây đều thuộc `test` trong `data/external/t8_group_split/split_assignments.jsonl` và có flow do T5 T8 sinh (`MODEL_GENERATED`, checkpoint `ttalgies/v2a-t8-train-output/final`). Từ mỗi flow, template generator có sẵn sinh một PoC draft và một reference exploit code tĩnh, **chưa chạy** (`NOT_EXECUTED`, `STATIC_ONLY`).

| Vai trò | CVE | Nhóm CAPEC | Split | Lớp template | Lý do |
|---|---|---|---|---|---|
| Ví dụ làm tốt | CVE-2000-1205 | CAPEC-588 (DOM-Based XSS) | test | xss | Nhóm tốt nhất |
| Ví dụ trung bình | CVE-1999-0022 | CAPEC-540 (Overread Buffers) | test | generic_http | Nhận đúng nhãn cao nhưng đầu ra lặp; mô tả không khớp lớp template nào |
| Ví dụ thất bại | CVE-2002-2305 | CAPEC-7 (Blind SQL Injection) | test | sql_injection | 98,8% đầu ra là một đoạn duy nhất |

Artifact trong `artifacts/test-poc-demo/<CVE>/`: `flow_model_generated.txt`, `workflow.json`, `poc_draft.json`, `exploit_reference.txt` (đuôi `.txt` để không chạy nhầm), `manifest.json`. Manifest ghi `flow_source: MODEL_GENERATED`, `exploit_code_source: GENERATED_TEMPLATE`, `execution_status: NOT_EXECUTED`, `validation_status: STATIC_ONLY`, `split: test`.

Hai CVE có thêm probe read-only riêng theo mô tả CVE (`cve_profile` trong manifest): CVE-2000-1205 (`exploit_reference_cve.txt`, `poc_draft_cve.json`) probe reflection tại `/cgi-bin/printenv.pl` với marker HTML lành tính `<b>V2A_XSS_PROBE</b>`; CVE-2002-2305 probe lỗi SQL tại `/agentadmin.php` với hai tham số `agentname`, `agentpassword` và chỉ dấu nháy đơn `1'`. CVE-1999-0022 (buffer overflow cục bộ trong rdist) không có probe riêng an toàn, chỉ có baseline `generic_http`.

Đã chạy thử hai probe trên mini-lab tổng hợp localhost (`labs/mini-lab-test-set/app.py`, `127.0.0.1:18080`, `SYNTHETIC_MINI_LAB`, `real_cve_reproduced: false`): CVE-2000-1205 trả `UNENCODED_REFLECTION_OBSERVED`; CVE-2002-2305 trả `SQL_ERROR_SIGNATURE_OBSERVED` cho cả hai tham số; CVE-1999-0022 không chạy. Bằng chứng ở `artifacts/test-poc-demo/lab_verification.json`; gói tóm tắt ở `docs/poc-demo-package-vi.md`.

Giới hạn: reference code là probe read-only trên loopback (không shell/persistence/file write, không trích xuất dữ liệu, không crash/shellcode). Probe riêng cho từng CVE chỉ kiểm tra reflection hoặc lỗi SQL theo mô tả CVE; endpoint và method (GET) là giả định, **không phải exploit chạy được cho CVE thật**; mới chỉ chạy trên mini-lab tổng hợp, chưa chạy trên phần mềm thật. Với CVE-1999-0022, mô tả buffer overflow không khớp lớp template nào nên chỉ sinh probe baseline `generic_http` — đúng như đầu ra của mô hình (lệch sang mail server). Sinh lại bằng `scripts/generate_test_poc_artifacts.py`.

Không dùng `CVE-2021-44228` làm mẫu demo của protocol này, vì CVE này không nằm trong bộ 55.420 dòng T8. Mẫu nào cũng phải ghi nguồn split từ `split_assignments.jsonl`.

### 5.6. Tài nguyên và FLAN-T5

- Đo tài nguyên chỉ trên CPU cục bộ với pipeline rule-based (20 CVE), không so được với A100 của paper. T5 inference chưa chạy do RAM khả dụng dưới 6 GiB.
- FLAN-T5-base đã train xong trên Kaggle (T8 split, 5 epoch, global step 3235, checkpoint đã verify; dataset train output đã tạo), eval kernel `ttalgies/v2a-flan-t5-base-group-split-eval-only` đang QUEUED, **chưa có kết quả eval**.

## 6. Sai lệch so với paper

| Hạng mục | Paper | Đồ án | Ghi chú |
|---|---|---|---|
| Phần cứng | A100 32GB | T4 ×2 | Tài nguyên |
| Số CVE | 114.560 | 114.560 (snapshot Kaggle riêng) | Không có trong Git |
| Số CAPEC có flow | ~1.024 | 176 | Thiếu flow cho nhiều CAPEC |
| Epoch | 50 | Stage 1 dừng ở 30 (seed 45, không verified) và 5 (T8); Stage 2 dừng ở 5 | Không hoàn thành 50 epoch |
| BLEU Stage 1 | 0,7589 | 0,1640 (T8, test nhóm) | Protocol và dữ liệu khác |
| CAPEC | 89/100 | 87/100 (nhãn vòng tròn); 0,19–0,33 (độc lập) | Đảo chiều trên bộ độc lập |
| Đánh giá con người | 3 chuyên gia, 86,9% | N=0 reviewer | Chưa thực hiện |
| FLAN-T5 | BLEU 0,6813 | Train xong, eval đang QUEUED, chưa có kết quả | Đã chuẩn bị protocol |
| Truy xuất mã ExploitDB (SBERT, §2.4) | Có | Benchmark mô tả metadata: TF-IDF MRR 0,7407 > SBERT 0,6886 (nhãn yếu); code/PoC chỉ có module có điều kiện và 1 bản ghi thử | Không chạy mã; không paper-comparable |
| Luồng sinh + mã trên GUI | Có | Luồng sinh có nhãn; mã là reference template tĩnh (`GENERATED_TEMPLATE`, `NOT_EXECUTED`, `STATIC_ONLY`) | Không sinh exploit chạy được |

## 7. Hạn chế

1. **Chất lượng sinh luồng thấp.** BLEU 0,1640 trên T8 test nhóm (và 0,1080 trên seed 45 chưa xác minh) cùng với việc chỉ có 18 output khác nhau cho thấy văn bản sinh ra trùng lặp và lệch xa reference. Nguyên nhân khả dĩ: nhãn rỗng trong `target_techniques` (14,2% dòng), đầu vào CVE-only, chỉ 17 flow reference (một CAPEC một target) trong test, và cắt chuỗi do giới hạn 512 token.
2. **Nhãn split chưa nhất quán.** Metrics của T8, seed 44, seed 45 và Stage 2 seed 43 đều ghi `split: validation` trong khi báo cáo gọi là test. T8, Stage 2 seed 43 (10.117/10.117) và Stage 2 v2 seed 46 (2.112/2.112) đã được đối chiếu thuộc test nhóm; seed 44 và seed 45 vẫn chỉ dựa vào nhãn trong metrics; seed 45 chưa xác minh provenance. Metrics v2 seed 46 ghi đúng `split: test`.
3. **Rò rỉ dữ liệu trong validation cũ.** 11.083/11.089 target validation xuất hiện nguyên văn trong train. Số liệu từ validation cũ chỉ phản ánh mức khớp template.
4. **BLEU/ROUGE không đo được tính đúng của luồng.** Paper cũng thừa nhận điều này. Đồ án không kiểm chứng luồng trong sandbox.
5. **Không có đánh giá con người.** Mọi nhận định về độ hữu ích chỉ dựa trên metric tự động.
6. **Kết quả CAPEC không ổn định.** Bộ 100 CVE có nhãn vòng tròn; bộ độc lập 21 trường hợp quá nhỏ để kết luận chắc chắn.
7. **Lab thực thi chỉ có một CVE hoàn chỉnh (`cve-001`).** `cve-002` và `cve-003` là placeholder. CI run #81 đã pass Docker lab integration cho commit mục tiêu; không chạy Docker cục bộ trong đợt kiểm tra này.
8. **Seed đã đóng.** Seed 42, 43, 44, 45, 46 đều đã dùng cho test; thí nghiệm mới phải dùng seed khác (≥47).
9. **Checkpoint.** Chỉ có hash trọng số và manifest; không có file trọng số đầy đủ trong repo, nên chưa kiểm tra suy luận lại trong lượt này. (Riêng Stage 2 v2 đã tải checkpoint `final/` về local để tạo dataset train output; hash đã verify.)
10. **Stage 2 không vượt baseline tầm thường.** Trên test seed 46 (2.112 dòng, 17 reference), model v2 chỉ có 15 output, 0 exact match, 744/2.112 output thiếu phase Exploit, BLEU 0,1605 / ROUGE-L 0,2259 thấp hơn baseline đa số 0,5708/0,6055. Bản seed 43 cũng thấp hơn baseline (0,2817/0,3711 vs 0,5459/0,5863). Vì vậy không dùng metric Stage 2 để tuyên bố chất lượng ánh xạ technique; implementation đầy đủ nhưng kết quả khoa học là âm tính.

## 8. Kết luận

Đồ án đã xây dựng pipeline phòng thủ có bằng chứng cho các bước CVE → CAPEC, sinh luồng bằng T5, và ánh xạ sang mô tả ExploitDB. Kết quả được báo cáo trung thực, kể cả khi thấp hơn paper. Đồ án không đạt các claim định lượng chính của paper (BLEU 0,7589, 86,9% đúng qua đánh giá con người, 3 chuyên gia), không tái tạo đầy đủ paper, và không sinh exploit chạy được hay thực thi mã khai thác; mã chỉ là reference template tĩnh có nhãn.

Đã thực hiện trong đợt đồng bộ:

1. Đã chuyển mẫu demo mặc định của GUI khỏi `demo_seed45_test.json` (seed 45 chưa xác minh, và là train trong T8 seed 42) sang mẫu test T8 đã xác minh (CVE-2000-1205, CVE-1999-0022, CVE-2002-2305) qua `evaluation/datasets/demo_t8_test.json`, khớp artifact trong `artifacts/test-poc-demo/`; file seed-45 cũ được dán nhãn `PROVENANCE_UNVERIFIED`.

Hướng tiếp theo:

2. Chạy đánh giá con người với ít nhất 3 reviewer, dùng protocol trong `docs/human-evaluation/`.
3. Hoàn tất eval FLAN-T5-base sau khi train xong, dùng cùng scorer với T5.
4. Mở rộng coverage CAPEC có flow và xử lý nhãn rỗng trong `target_techniques`.
5. Mở rộng benchmark truy xuất mã/PoC ExploitDB (§2.4); benchmark metadata nhãn yếu đã chạy nhưng không paper-comparable.

## Phụ lục: tham chiếu nguồn

- Paper gốc: Kumari & Yadav, JISA 99 (2026) 104420 (`Bài báo để làm dựa trên.pdf`).
- Sai lệch chi tiết: `docs/paper-deviation-report-vi.md`.
- Ma trận đối chiếu: `reports/execution/paper-alignment-matrix.md`.
- Stage 1: `docs/t5-stage1-final-vi.md`, `docs/t5-stage1-paper10-eval-vi.md`, `reports/execution/t8-group-split-retrain-report.md`.
- Điều tra seed 45: `reports/demo-readiness/02-seed45-provenance-investigation.md`.
- Stage 2: `docs/evaluation/t5-stage2-protocol.md`, `docs/stage2-exploit-mapping-report-vi.md`, `reports/execution/stage2-numeric-evaluation-2026-12-24.md`, `reports/execution/stage2-test-metrics-breakdown.json`, `reports/execution/stage2-v2-training-report-2026-12-25.md`, `reports/execution/stage2-v2-eval-report-2026-12-25.md`, `reports/execution/stage2-v2-test-metrics-breakdown.json`, `reports/execution/stage2-mapper-comparison-2026-12-24.md`.
- CAPEC: `docs/capec-selection-report-vi.md`.
- Truy xuất ExploitDB: `reports/execution/exploitdb-code-retrieval-report.md`.
- Đánh giá con người: `reports/execution/human-evaluation-status-20261224.md`, gói pilot 20 CVE T8 test `reports/human-evaluation/README.md` (N=0 reviewer, score sheet trống).
- Gói demo exploit/PoC (3 CVE test, mini-lab tổng hợp): `docs/poc-demo-package-vi.md`, `artifacts/test-poc-demo/`, `labs/mini-lab-test-set/`.
- Kịch bản demo cuối kỳ: `docs/defense/final-demo-script-vi.md`.
