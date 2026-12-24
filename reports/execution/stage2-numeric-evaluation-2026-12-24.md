# Stage 2 numeric evaluation — 2026-12-24

Mục tiêu: đánh giá Stage 2 bằng số trên chính protocol của Stage 2 (seed 43, test
10.117 dòng), tách khỏi Stage 1 và không dùng kết quả demo làm bằng chứng.
Đây là phân tích lại các prediction đã lưu, **không chạy inference mới** vì
checkpoint Stage 2 không có trong checkout này.

## 1. Nguồn và kiểm chứng provenance

- Prediction: `data/external/t5_stage2_full_eval_output/t5_stage2_test_eval/predictions.jsonl`
  (10.117 dòng, 10.117 `cve_id` khác nhau).
- Metrics gốc: `data/external/t5_stage2_full_eval_output/t5_stage2_test_eval/metrics.json`.
- Split: `data/external/stage2_split_kaggle/split_manifest.json` (seed 43,
  `GROUP_DISJOINT`; train 44.684 / validation 619 / test 10.117).
- Đối chiếu membership: 10.117/10.117 prediction thuộc **test**; 0 train, 0 validation.
- Hash `metrics.json`, `predictions.jsonl`, `eval_status.json` khớp
  `eval_manifest.json` sau khi chuẩn hóa CRLF → LF của Windows.
- Kết quả phân tích chi tiết: `reports/execution/stage2-test-metrics-breakdown.json`.

## 2. Metric gốc và tính lại cục bộ

| Metric | Artifact ghi | Tính lại bằng `evaluation/generation/metrics.py` |
|---|---:|---:|
| Sentence BLEU (mean) | 0,2817 | 0,2829 |
| Corpus BLEU | 0,3631 | 0,3646 |
| ROUGE-1 F1 | 0,4333 | 0,4331 |
| ROUGE-2 F1 | 0,2992 | 0,2992 |
| ROUGE-L F1 | 0,3711 | 0,3710 |

Chênh lệch nhỏ do tokenizer/implementation cục bộ; hai cách tính cho cùng kết luận.
Đây là task `target_exploit_techniques` (mô tả ExploitDB), **không so trực tiếp**
với Stage 1 (0,1640) hay Table 5 của paper (0,7589).

## 3. Phân bố output và reference

| Chỉ số | Giá trị |
|---|---:|
| Rows | 10.117 |
| Unique predictions | 32 |
| Unique references | 13 |
| Exact match | 0 / 10.117 |
| Top-1 prediction | 3.430 rows (33,90%) |
| Top-5 prediction coverage | 71,91% |
| Top-1 reference | 5.400 rows (53,38%) |
| Top-5 reference coverage | 95,58% |

Test chỉ có 13 reference text khác nhau cho 10.117 CVE vì target được tạo bằng cách
ghép mô tả ExploitDB theo technique, và nhiều CVE dùng chung một tập technique.

## 4. Majority-reference baseline

Nếu dự đoán đúng reference phổ biến nhất (5.400/10.117 dòng) cho **mọi** row, không
dùng thông tin CVE:

| Metric | Model Stage 2 | Majority-reference baseline |
|---|---:|---:|
| Sentence BLEU | 0,2817 | **0,5459** |
| ROUGE-L F1 | 0,3711 | **0,5863** |

Baseline tầm thường cao hơn model. Vì vậy BLEU/ROUGE 0,2817/0,3711 **không chứng minh**
Stage 2 học được ánh xạ CVE → exploit technique; phần lớn điểm đến từ việc đoán trùng
một số target phổ biến. Cần báo cáo con số này cùng lúc với metric gốc.

## 5. Chia theo phase

Chỉ tính các row mà cả prediction và reference đều có nội dung ở phase đó:

| Phase | n (cả hai non-empty) | BLEU mean | ROUGE-L F1 mean |
|---|---:|---:|---:|
| Explore | 7.426 | 0,5502 | 0,5729 |
| Experiment | 8.961 | 0,2531 | 0,3004 |
| Exploit | 5.808 | **0,0159** | **0,0626** |

Phase Exploit gần như không khớp reference. Về mặt phase marker, cả 10.117 prediction
và 10.117 reference đều có đúng thứ tự `Explore → Experiment → Exploit`; tuy nhiên
nhiều phase rỗng nội dung: `Stage2TechniqueGenerator` parse ra non-empty
Explore 8.055, Experiment 9.161, Exploit 7.777 rows (trên 10.117).

## 6. Liên hệ với `stage2.py`

`src/vuln2action/generation/stage2.py` là wrapper runtime cho checkpoint Stage 2:
- input chỉ là CVE description (khớp protocol huấn luyện),
- output gắn `status: STAGE2_MODEL_OUTPUT`, `verified_mapping: false`,
  `label: candidate exploit-technique suggestions`,
- `parse_technique_phases` tách phase và giữ phần chưa có marker ở `"Unphased"`.

Wrapper này không tạo ra artifact Kaggle ở trên (artifact do kernel
`ttalgies/v2a-t5-stage2-eval-only` v1 tạo); nó dùng cùng loại checkpoint/protocol
nhưng chưa được đánh giá riêng vì không có trọng số trong repo. Unit test
`tests/unit/test_stage2_generator.py` xác nhận nhãn candidate và parser.

## Kết luận trung thực

- Stage 2 **đã có** đánh giá số trên test riêng seed 43 (10.117 dòng), không còn ở
  trạng thái "chỉ có demo".
- Tuy nhiên chất lượng thấp: 32 output khác nhau, 0 exact match, BLEU/ROUGE thấp hơn
  baseline đa số, phase Exploit gần 0.
- Không phải verified mapping, không so được với Table 5, không phải human evaluation.
- Trạng thái trong `paper-alignment-matrix.md` giữ **PARTIAL**, không nâng lên COMPLETE.
