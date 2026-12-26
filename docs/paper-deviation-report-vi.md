# Báo cáo sai lệch so với paper

Trạng thái: **CẬP NHẬT ĐẾN 2026-12-25**. Cập nhật Stage 2 v2 (ordered technique extraction, TF-IDF/W2V mapper comparison, `target_exploit_flow`, seed-46 group split, train/eval artifact), T8 fixed test, Stage-2 seed-43 historical, Stage 1 resume (seed 44/45), human-eval N=0 và evidence sprint từ `origin/main`; không còn là draft cũ ngày 22/11. Các báo cáo execution cũ hơn chỉ có giá trị lịch sử, lấy artifact mới nhất làm chuẩn.

Không được trình bày tài liệu này như kết quả tái tạo đầy đủ paper.

**Registry holdout duy nhất:** `docs/evaluation/split-registry.md` — seed 42/43/44/45/46 đều **CLOSED** (test chấm đúng 1 lần), không tune/chạy lại; thí nghiệm mới phải dùng seed ≥47.

## Cập nhật từ evidence sprint (`origin/main`, giữ nguyên bảng số liệu của nhánh `dev` ở dưới)

- **Human evaluation vẫn chưa có điểm**: `reports/execution/human-evaluation-status-20261224.md` ghi **NOT EVALUATED, N=0 reviewer**; gói pilot 20 CVE T8 test đã sẵn sàng (`artifacts/human-eval/reviewer-packet-t8test-20-20261225.zip`) nhưng chưa có người chấm. Script ingest + fixture `synthetic` chỉ dùng cho test; không tự điền điểm.
- **LLM-judge là bổ sung, không phải human eval**: `reports/llm-judge-evaluation/report.md` — 3 pass của **cùng một judge model**, 0 reviewer người; không thay Table 6 của paper.
- **PoC retrieval**: module opt-in `--fetch-code` (mặc định tắt), cache gitignore, text bounded, SHA-256 + source URL, GUI read-only; **không đổi executor/validator/planner/labs**. Xem `reports/execution/exploitdb-code-retrieval-report.md`. Mapping mặc định vẫn metadata-only.
- **Paper-alignment matrix**: coverage implementation **52,3/100** (57,5/110) theo trọng số tự khai báo; Stage 2 implementation COMPLETE có direct evidence nhưng metric thấp hơn baseline — không phải tỉ lệ scientific reproduction. Xem `reports/execution/paper-alignment-matrix.md`.
- **Resource measurement**: local rule-based CPU, không so được với A100 của paper. Artifact v2 ghi hash input cũ không khớp pilot CSV hiện tại; đã chạy lại với input đã verify (`resource-measurement-20261225.json`: latency mean 800,075 ms, working set mean 213,950 MiB). Xem `reports/execution/resource-measurement-20261215.md`.
- **FLAN-T5**: train đã COMPLETE trên Kaggle (T8 split, 5 epoch, checkpoint đã verify; dataset train output ready), eval kernel đang QUEUED, **chưa có kết quả eval**. Xem `reports/execution/flan-t5-base-protocol.md`.
- Audit CVE thật / ExploitDB / CAPEC: `reports/real-cve-demo/`, `reports/exploitdb-integration/`, `reports/capec-evaluation/`.

## 1. Mục tiêu và phạm vi

Vuln2Action-Lab là đồ án phòng thủ, lấy cảm hứng từ kiến trúc của Vuln2Action
(Kumari & Yadav, JISA 99 (2026) 104420). Mục tiêu là xây pipeline có bằng chứng
trong lab cô lập, không phải sao chép số liệu hay trọng số của paper.

## 2. Paper methodology (tóm tắt)

CVE/CWE/CAPEC/ExploitDB -> TF-IDF hoặc Word2Vec + cosine chọn CAPEC -> T5 sinh
execution flow Explore/Experiment/Exploit -> ánh xạ technique sang ExploitDB ->
truy xuất code bằng SBERT -> Flask GUI -> BLEU/ROUGE, CAPEC accuracy, so sánh
FLAN-T5, đo tài nguyên và human evaluation.

## 3. Kiến trúc repo

`connectors/` -> `domain/` -> `retrieval/` -> `generation/` ->
`reproduction/` -> `evidence/` -> `pipeline/`; API và GUI là lớp demo. Mọi
xuất phát đều opt-in, executor chỉ chạy argv từ manifest trên localhost.

## 4. Nguồn dữ liệu

| Thành phần | Nguồn | Nhóm tự gán? |
|---|---|---|
| CVE description | NVD 2.0 | Không |
| CVE->CWE | NVD | Không |
| CWE->CAPEC | MITRE `Related_Weakness` | Không |
| CAPEC flow | MITRE `Execution_Flow` | Không |
| CVE->CAPEC reference | Galeax/CVE2CAPEC | Không |
| Independent label | MITRE `Example_Instances` | Nhóm viết tiêu chí trích xuất, nhãn chép nguyên văn |
| Sample CVE | Nhóm tạo (fake) | Có |
| Validator XSS | Nhóm viết | Có |

Snapshot 114.560 CVE nằm ở dataset Kaggle riêng, **không có trong Git**.
Repo chỉ lưu script build.

## 5. Mapping CVE/CWE/CAPEC

- TF-IDF 86/100, Word2Vec 87/100; paper 89/100.
- Benchmark 120 CVE có circular label: Galeax sinh nhãn từ cùng quan hệ
  CWE->CAPEC dùng để tạo candidate. Không được dùng làm bằng chứng ranking.
- Independent set 21 case: TF-IDF Top-1 0,3333, Word2Vec 0,1905; coverage 12/21.
  Kết luận đảo ngược so với benchmark circular.

## 6. Retrieval

Benchmark 9 CVE tracked. README ghi semantic P@3 0,296; máy có raw MITRE XML
chạy ra 0,3333 do enricher đọc snapshot local (`retrieval/semantic.py:236-240`).
Đây là khác biệt môi trường, không phải lỗi code; phải ghi rõ khi trích số.

## 7. T5 generation

- Stage 1 sau resume trên kernel `alexdannguyen/v2a-stage1-resume-checkpoint-3465`:
  BLEU 0,4802 và ROUGE-L F1 0,5659 trên 11,089 validation rows; checkpoint
  `3465 → 4158`, epoch 6. Đây là observed validation result trên split có leakage
  11,083/11,089; không phải independent evaluation, generalization evidence hay
  paper-comparable result. Chi tiết: `docs/t5-stage1-final-vi.md`.
- T8 đã chấm 8.303 CVE thuộc tập test chia theo nhóm, với sentence BLEU 0,1640,
  corpus BLEU 0,2581 và ROUGE-L F1 0,2808. Số liệu này thuộc bộ dữ liệu và giao
  thức của nhóm. Xem [bộ kết quả đã lưu](../data/external/t8_full_eval_output/README.md).
- Tập test có 17 văn bản tham chiếu khác nhau và T5 sinh 18 văn bản khác nhau.
  Năm văn bản sinh phổ biến nhất chiếm 6.877/8.303 mẫu. Trong một nhóm có
  2.207 CVE chung tham chiếu, 2.181 CVE nhận cùng một đầu ra. Các số đếm này
  mô tả độ lặp, còn độ phù hợp với tham chiếu được đo bằng BLEU và ROUGE.
- Kết quả cũ đã có (không phải kết quả chạy hiện tại): CVE-only BLEU 0,1640
  (10 epoch) / 0,2567 (1 epoch), paper 0,7589; collapse về 25 prediction duy
  nhất trên 11.089 dòng; 11.083/11.089 validation target trùng train.
- CAPEC-conditioned 0,8594 và hybrid 0,7508 là protocol khác, **không so trực
  tiếp** với 0,7589 của paper.
- Validation cũ có trùng lặp văn bản đích. T8 giữ riêng các nhóm test theo
  manifest. Các kết quả test đã công bố được dùng để báo cáo, với việc chọn
  cấu hình cho thí nghiệm sau thực hiện trên dữ liệu phát triển riêng.

## 8. Reproduction lab

`cve-001`: vulnerable + patched, validator kiểm tra marker, allowlist action,
evidence có generation input/output, workflow, plan. Hai action cùng gọi một
validator marker cố định -> đây là provenance, chưa phải bằng chứng workflow
sinh đúng payload. `cve-002/003` là placeholder.

## 9. Evidence

`EvidenceBundle` lưu generation (CVE, contexts, CAPEC, output), workflow, plan,
log và validation result. Chưa lưu checkpoint/model id; chưa phân biệt
reference flow và generated flow. Xem `reports/t5-pipeline-evidence-audit.md`.

## 10. Benchmark methodology

Freeze independent set tại `docs/evaluation/capec-independent-freeze.md`
(SHA-256 `93128e50...49c8`). Protocol group-split cho T5 nằm ở
`docs/evaluation/t5-group-split-plan.md`. Không tune benchmark theo kết quả.

## 11. Kết quả đánh giá

| Hạng mục | Giá trị repo | Ghi chú |
|---|---|---|
| Retrieval P@3 (README) | 0,296 | local có raw XML: 0,3333 |
| CAPEC Top-1 (120, circular) | 87/100 | không dùng làm bằng chứng độc lập |
| CAPEC Top-1 (independent, TF-IDF) | 0,3333 all / 0,5833 reachable | 21 case, coverage 12/21 |
| Stage 1 BLEU/ROUGE | BLEU 0,4802; ROUGE-L F1 0,5659 | 11,089 validation rows, resume 3465→4158, epoch 6; observed validation, leakage 11,083/11,089, không generalization |
| SBERT retrieval | Đã chạy `--mapper sbert`: 665 technique → 45.538 mô tả | Chỉ mô tả + `file_path`; không tải mã exploit; chưa phải §2.4 đầy đủ |
| Stage 2 v2 (paper-aligned) | Fixed test seed 46 (`target_exploit_flow`, 2.112 rows): BLEU 0,1605; ROUGE-L F1 0,2259 | Thấp hơn majority baseline 0,5708/0,6055; 15 output/17 reference; 744/2.112 output thiếu phase Exploit; implementation COMPLETE nhưng kết quả âm tính, không paper-comparable |
| Stage 2 CVE-only (lịch sử) | Fixed test seed 43 (`target_exploit_techniques`, 10.117 rows): BLEU 0,2817; ROUGE-L F1 0,3711 | Có artifact + hash; dưới baseline 0,5459/0,5863; khác task với stage 1, không paper-comparable |
| SBERT description mapping | `data/processed/reproduction/flow_dataset_stage2_sbert/` | mean cosine 0,5098; threshold 0,0 đóng băng trước eval; KHÔNG tải mã exploit |
| SBERT retrieval benchmark (weak labels) | Test 5.392 CVE: TF-IDF MRR 0,7407 / R@1 0,6188; SBERT 0,6886 / 0,5780; Word2Vec 0,1021 / 0,0650 | 55.420 CVE, 46.710 mô tả, 6.740 CVE có nhãn; nhãn yếu ExploitDB CVE code, không phải đánh giá độc lập hay paper protocol; `reports/execution/sbert-retrieval-benchmark.md` |
| GUI generated-flow | Đã nối checkpoint T8 local `data/external/t8_checkpoint/final`, smoke test `status=generated`, đủ 3 phase | Nhãn "observed generated – chưa validated"; demo freeze vẫn SIMULATED/reference-only |
| T8 fixed test | Sentence BLEU 0,1640, corpus BLEU 0,2581, ROUGE-1 F1 0,4036, ROUGE-2 F1 0,1923, ROUGE-L F1 0,2808 | 8.303 CVE, không trùng nhóm với train hoặc validation theo manifest, 5 epoch trên 2×T4 |
| Stage 1 resume fixed test (mới) | BLEU 0,1390; ROUGE-1 F1 0,3976; ROUGE-2 F1 0,1557; ROUGE-L F1 0,2563; 5.352 rows | Resume đúng từ step 3000 → epoch 10, test seed 44 khác T8 seed 42 → **không so trực tiếp**; không paper-comparable |
| **Checkpoint cuối — epoch 30/50** | `global_step=24510`, weights SHA-256 `cc0619fe…dab9`, `train_loss=0,0006865`; **test seed 45: BLEU 0,1080 / ROUGE-L F1 0,2601 (1.549 rows)** | **Chốt dừng tại epoch 30**, test chấm đúng 1 lần; không resume/tune thêm; không paper-comparable |
| Group-split validation (lần chạy nhầm) | BLEU 0,2033; ROUGE-L F1 0,2895; 5.736 rows | Do notebook cũ ghi cả 3 split; **không phải test**, chỉ để đối chiếu |

## 12. Human evaluation

Dự kiến 20 CVE, **1 advisor reviewer**. Gói pilot 20 CVE test T8 đã sẵn sàng
(`reports/human-evaluation/`, zip `artifacts/human-eval/reviewer-packet-t8test-20-20261225.zip`)
nhưng hiện **N=0 reviewer**, chưa có score sheet thật. LLM-judge chỉ là tín hiệu
bổ sung (3 pass cùng một model family), không phải human evaluation.
Không gọi là 3 chuyên gia, không tái tạo Table 6 của paper.

## 13. Giới hạn

- Dataset nhỏ hơn paper về số CAPEC có flow (176 so với ~1.024).
- FP16 từng gây NaN; chuyển FP32 là lựa chọn triển khai, không đổi protocol.
- Chạy 6 epoch thực tế sau resume từ checkpoint epoch 5, không phải 50 epoch hoàn thành.
- T4 x2 thay A100 32GB.
- Local exploit code không được đưa vào Kaggle hay evidence công khai.
- CI chưa kiểm chứng Docker lab integration (2 test skip).
- SBERT đã ánh xạ technique → mô tả/đường dẫn ExploitDB; benchmark metadata đã chạy nhưng dùng nhãn yếu và SBERT không vượt TF-IDF (MRR 0,6886 vs 0,7407); chưa truy xuất/benchmark code, không gọi là hoàn thành §2.4.
- GUI đã có generated-flow với checkpoint T8 local, nhưng demo freeze vẫn dùng SIMULATED/reference flow; output sinh được dán nhãn "observed generated – chưa validated".
- Bộ kết quả đánh giá T8 có trong Git. Báo cáo T8 ghi checkpoint của lượt
  huấn luyện mới được lưu trên Kaggle.

## 14. Bảng sai lệch bắt buộc

| Paper | Repo implementation | Deviation | Evidence |
|---|---|---|---|
| 114.560 CVE, A100 | 114.560 CVE, T4 x2 | Khác phần cứng | `docs/paper-reproduction.md`, Kaggle kernel |
| Một số thí nghiệm chạy 50 epoch | T8 dừng sau 5 epoch, FP32 | Khác lịch huấn luyện | [Báo cáo T8](../reports/execution/t8-group-split-retrain-report.md) |
| BLEU 0,7589 (Bảng 5) | T8 test sentence BLEU 0,1640, corpus BLEU 0,2581 | Dữ liệu và giao thức đánh giá khác nhau | [Metrics T8](../data/external/t8_full_eval_output/t5_group_split_test_eval/metrics.json) |
| 3 chuyên gia | 1 advisor reviewer | Khác số reviewer | `docs/human-evaluation/protocol.md` |
| CAPEC 89/100 | 87/100; independent TF-IDF 0,3333 | Thấp hơn và đảo chiều ranker | `docs/capec-selection-report-vi.md`, `docs/analysis.md` |
| SBERT + threshold | Đã chạy `--mapper sbert` bằng `all-MiniLM-L6-v2`, threshold 0,0 | Chỉ mô tả + `file_path`; chưa retrieve code; không paper-comparable | `scripts/map_techniques_exploitdb.py`, `data/processed/reproduction/flow_dataset_stage2_sbert/flow_stats.json` |
| Flask GUI với generated flow | Đã nối checkpoint T8 local, smoke test `generated` + nhãn observed | Demo freeze vẫn SIMULATED/reference-only | `gui/app.py`, `gui/templates/index.html` |
| Stage 2 / exploit-enriched target | Seed 46 v2: BLEU 0,1605, ROUGE-L F1 0,2259 (2.112 rows), dưới baseline 0,5708/0,6055; seed 43 cũ: 0,2817/0,3711 (10.117 rows) | Khác task với stage 1; implementation COMPLETE nhưng kết quả chất lượng thấp, không paper-comparable | [Báo cáo Stage 2 v2](../reports/execution/stage2-v2-eval-report-2026-12-25.md) |
| 80% train / 20% validation | T8 chia theo nhóm với 41.381 dòng train, 5.736 validation và 8.303 test | Nhóm báo cáo điểm trên tập test cố định | [Báo cáo T8](../reports/execution/t8-group-split-retrain-report.md) |

## 15. Future work

**Stage 1 đã chốt dừng ở epoch 30/50** — không resume, không tune để đuổi 0,7589.
Việc còn lại: human eval 3 reviewer, FLAN-T5 + đo tài nguyên. Test seed 45 đã chấm xong
(BLEU 0,1080), không tune lại. SBERT mapping, GUI generated-flow và Stage 2 đã có kết quả
observed; phần còn thiếu của §2.4 là retrieve code từ ExploitDB. Lab `cve-002/003`
chỉ làm nếu còn thời gian.

## Cấm khi hoàn thiện báo cáo

Không ghi 3 chuyên gia; không gộp CVE-only/gold-CAPEC/hybrid; không ghi 50 epoch
đã hoàn thành; không gọi BLEU leakage là generalization; không nói SBERT/Stage 2
đã tái hiện đầy đủ paper; không nói nhóm tái tạo đầy đủ paper.
