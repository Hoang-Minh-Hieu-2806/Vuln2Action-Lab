# Đánh giá tiến độ đồ án so với paper Vuln2Action

Ngày chấm: **2026-12-14**. Paper đối chiếu: S. Kumari, G. Yadav,
"Vuln2Action: An LLM-based framework for generating vulnerability reproduction
steps and mapping exploits", *JISA* 99 (2026) 104420.

Tài liệu này chỉ đọc và chấm; không sửa code sản phẩm. Số liệu paper lấy từ PDF
gốc và bảng "Paper facts to target" trong `docs/paper-reproduction.md`; số liệu
repo lấy từ README, báo cáo trong `docs/`, artifact trong `data/external/` và
lần chạy test ngày 2026-12-14.

## 0. Kết luận ngắn

| Cách đọc | % |
|---|---:|
| **Tổng hợp có trọng số (chính)** | **68,0 %** |
| Chỉ lõi paper-faithful (lớp 1 + lớp 2, chuẩn hoá lại) | 65,4 % |
| Cách đọc chặt: chỉ hạng mục đạt ≥ 0,9 mới tính | 51,3 % |
| Dao động khi đổi trọng số (40/40/20 … 60/30/10) | 62,2 – 68,9 % |

Ba lớp: **phương pháp paper 87,3 %**, **kết quả số paper 28,9 %**,
**sẵn sàng nộp/bảo vệ 78,6 %**.

Con số 68 % không có nghĩa paper có thể chấp nhận tái tạo; nó là tiến độ đồ án
theo rubric công bố ở mục 1. Đồ án đã làm đúng gần hết *phương pháp*, nhưng phần
*lặp lại được kết quả số* của paper vẫn còn xa (BLEU, FLAN-T5, human eval).

## 1. Rubric công bố trước khi chấm

**Thang điểm từng hạng mục:** `done = 1,0`; `partial` = giá trị nêu rõ trong bảng
(thường 0,5); `missing = 0`. Điểm mỗi lớp là trung bình cộng các hạng mục trong
lớp; điểm tổng:

```text
Tổng = 0,50 × L1 + 0,30 × L2 + 0,20 × L3
```

**Trọng số ba lớp:** L1 Phương pháp paper **50 %** (đồ án có tái hiện đủ các bước
không); L2 Kết quả số paper **30 %** (số đo được gần paper đến đâu); L3 Sẵn sàng
nộp/bảo vệ **20 %** (test, tài liệu, demo, lab).

**Quy tắc chấm:**

- Không dùng kết quả hybrid hay CAPEC-conditioned để so với paper: các protocol
  đó khác paper và chính repo đã ghi "không so trực tiếp".
- Artifact lớn nằm ngoài Git chỉ được tính khi có script + báo cáo ghi số; ghi rõ
  khi không kiểm tra lại được trong checkout này.
- Mỗi hạng mục phải có file/dòng hoặc artifact chứng minh; không suy đoán.
- Không chấm ROUGE riêng vì chưa có đủ Table 5 của paper trong ngữ cảnh làm việc;
  BLEU là đại diện cho nhóm metric sinh.

## 2. Danh mục paper và trạng thái repo

Sáu thành phần phương pháp theo `docs/paper-reproduction.md` mục "What full
reproduction means here", cộng chỉ số paper.

| # | Hạng mục paper | Paper | Repo | Trạng thái |
|---|---|---|---|---|
| 1 | Dataset tích hợp CVE/CWE/CAPEC/ExploitDB | 114.560 CVE; 28.831 CVE-CWE; 46.575 CWE-CAPEC; 915 CWE; 1.024 CAPEC | 114.560 CVE; 96.400 CVE-CWE; 1.212 cặp catalog; 984 CWE; 615 CAPEC (full local audit) | done, số lệch |
| 2 | Chọn CAPEC tốt nhất bằng TF-IDF và Word2Vec + cosine | 89/100 | Word2Vec 87/100, TF-IDF 86/100 (`docs/capec-selection-report-vi.md`) | done |
| 3 | T5 hai tầng sinh flow Explore/Experiment/Exploit | 50 epoch, 80/20, BLEU 0,7589 | T5-base, 5–10 epoch, fixed test BLEU 0,1640 (`data/external/t8_full_eval_output/.../metrics.json`) | done, sai lệch lớn |
| 4 | Map technique → ExploitDB rồi SBERT truy xuất code + threshold | Word2Vec cho mô tả; SBERT + threshold cho code | Word2Vec mô tả 665 technique → 45.538 mô tả; SBERT mô tả (`mapping/exploit.py:119`); **chưa truy xuất code** | partial |
| 5 | Flask GUI | Flask + HTML/Bootstrap/JS | `gui/app.py`, `gui/templates/index.html`; đã nối checkpoint T8 local (`gui/app.py:28`, `:286-293`) | done |
| 6 | Đánh giá: BLEU/ROUGE, CAPEC accuracy, FLAN-T5, tài nguyên, human eval | BLEU 0,7589; CAPEC 89/100; FLAN-T5-base 0,6813; A100; 3 chuyên gia | BLEU 0,1640; CAPEC 87/100; FLAN-T5-small 3 case BLEU 0; CPU latency; 0 điểm human | partial |

Ghi chú dataset: số CVE khớp tuyệt đối; các lệch còn lại do catalog công khai
hiện tại (CAPEC 3.9 có 615 entry, CWE 4.20 có 969) và cách đếm cặp, không phải
do thiếu bước build. Paper không công bố dataset gốc nên không thể khớp từng dòng.

## 3. Lớp 1 — Phương pháp paper (trọng số 50 %)

| Mã | Hạng mục | Điểm | Bằng chứng / lý do |
|---|---|---:|---|
| A1 | Dataset tích hợp đủ nguồn | 1,00 | `scripts/download_reproduction_data.py`, `scripts/build_reproduction_dataset.py`, `scripts/audit_reproduction_dataset.py`; 114.560 CVE; audit `ok: true` |
| A2 | Chọn CAPEC TF-IDF + Word2Vec + cosine | 1,00 | `src/vuln2action/mapping/{tfidf,word2vec,ranking}.py`, `scripts/select_capec.py`; cả hai phương pháp đã chạy 100 CVE |
| A3 | T5 hai tầng sinh execution flow | 1,00 | `generation/{t5,flow_dataset}.py`, `scripts/{train_t5,evaluate_t5}.py`; đã train stage 1 và stage 2, có artifact T8 |
| A4 | Map ExploitDB + SBERT code retrieval | 0,67 | 2/3 phần: Word2Vec mô tả, SBERT mô tả (`mapping/exploit.py:119-124` tự ghi "PoC retrieval is a separate optional stage"); truy xuất code + threshold chưa có |
| A5 | Flask GUI | 1,00 | `gui/app.py`; test `tests/unit/test_gui.py`; hiển thị CAPEC flow, ExploitDB description, generated flow |
| A6 | Bộ đánh giá paper | 0,57 | Trung bình 5 phần: BLEU/ROUGE 1,0; CAPEC accuracy 1,0; FLAN-T5 0,25; tài nguyên 0,5; human eval 0,1 |

Chi tiết A6:

- **BLEU/ROUGE:** `evaluation/generation/evaluate_generation.py`; artifact T8 có
  sentence BLEU 0,1640, corpus BLEU 0,2581, ROUGE-1 F1 0,4036, ROUGE-2 F1 0,1923,
  ROUGE-L F1 0,2808 trên 8.303 dòng.
- **CAPEC accuracy:** `evaluation/retrieval/evaluate_capec.py` + benchmark 120
  case (`results/evaluation/capec_20261029T131639Z/report.json`).
- **FLAN-T5:** script hỗ trợ `flan-t5` nhưng chỉ với `google/flan-t5-small`; lần
  chạy 3 case cho corpus BLEU 0,0000 (`docs/generation-evaluation.md:144-150`).
  Paper dùng FLAN-T5-base BLEU 0,6813. README dòng 207 ghi rõ "FLAN-T5 ... not
  implemented" ở mức paper.
- **Tài nguyên:** `data/external/t5_resource_measurement.json`: CPU, 5 CVE, mean
  6,578 s/flow, không đo RSS/GPU. Paper đo trên A100.
- **Human eval:** `docs/human-evaluation/` có protocol, form, 20 case, nhưng
  không có điểm nào; 1 advisor dự kiến thay vì 3 chuyên gia.

```text
L1 = (1,00 + 1,00 + 1,00 + 0,67 + 1,00 + 0,57) / 6 = 0,8733  → 87,3 %
```

## 4. Lớp 2 — Kết quả số paper (trọng số 30 %)

Điểm = tỷ lệ đạt so với paper (giới hạn tối đa 1), trừ hạng mục không đo được thì
0 hoặc partial theo ghi chú.

| Mã | Chỉ số | Paper | Repo | Điểm |
|---|---|---|---:|---:|
| B1 | CAPEC top-1 | 89/100 | 87/100 (Word2Vec) | 87/89 = **0,9775** |
| B2 | T5 BLEU | 0,7589 | 0,1640 (fixed test stage 1, paper-comparable) | 0,1640/0,7589 = **0,2161** |
| B3 | FLAN-T5 BLEU | 0,6813 (base) | Không có (chỉ 3 case small, BLEU 0) | **0** |
| B4 | Human eval | correctness 86,9 %; completeness 4,3/5; clarity 4,4/5 | 0 điểm | **0** |
| B5 | Đo tài nguyên | A100, 2,67 s/20 CVE | CPU 6,578 s/flow, 5 CVE, không RSS/GPU | **0,25** |

```text
L2 = (0,9775 + 0,2161 + 0 + 0 + 0,25) / 5 = 0,2887  → 28,9 %
```

Cảnh báo khi đọc B1: 87/100 đo theo đúng protocol Galeax/CVE2CAPEC như paper,
nhưng benchmark này gần "vòng tròn" vì nhãn sinh từ chính quan hệ CWE→CAPEC dùng
để tạo candidate. Bộ độc lập 21 case cho TF-IDF top-1 0,3333 (coverage 12/21) và
Word2Vec 0,1905 — thấp hơn nhiều. Không dùng số 87 để tuyên bố năng lực thật.

Không đưa vào L2: hybrid BLEU 0,7508 và CAPEC-conditioned 0,8594, vì khác
protocol (điều kiện CAPEC dự đoán, tập flow-eligible) và repo đã cấm so trực tiếp.

## 5. Lớp 3 — Sẵn sàng nộp/bảo vệ (trọng số 20 %)

| Mã | Hạng mục | Điểm | Bằng chứng / lý do |
|---|---|---:|---|
| C1 | Test và lint | 1,00 | `pytest tests/unit`: **354 passed in 31,52 s** (2026-12-14); `ruff check` sạch; `ruff format --check`: 152 file |
| C2 | Tài liệu và trung thực học thuật | 1,00 | `docs/paper-deviation-report-vi.md`, `docs/paper-reproduction.md`, mục "Cấm khi hoàn thiện báo cáo"; không nhận tái tạo đầy đủ |
| C3 | Tái lập và demo | 0,70 | `scripts/verify_demo_freeze.py`, artifact demo cve-001, GUI có checkpoint local; nhưng checkout chỉ có demo fixture 3 CVE, dataset lớn ngoài Git, test Docker opt-in chưa chạy |
| C4 | Hồ sơ bảo vệ | 0,90 | `docs/defense/` 4 tài liệu, `reports/defense/` 2 buổi rehearsal, `artifacts/demo/`; còn thiếu human eval và lab đầy đủ |
| C5 | Độ phủ lab cô lập | 0,67 | `labs/cve-001`, `cve-002`, `cve-003` đều có vulnerable/patched counterfactual và validator thật; các lab là teaching fixtures, không phải sản phẩm bên thứ ba |

```text
L3 = (1,00 + 1,00 + 0,70 + 0,90 + 0,33) / 5 = 0,786  → 78,6 %
```

## 6. Tính điểm tổng

```text
Tổng = 0,50 × 0,8733 + 0,30 × 0,289 + 0,20 × 0,786
     = 0,4367 + 0,0866 + 0,1572
     = 0,6805  → 68,0 %
```

Kiểm tra độ nhạy (cùng điểm hạng mục, đổi trọng số):

| L1 / L2 / L3 | Tổng |
|---|---:|
| 40 / 40 / 20 | 62,2 % |
| 50 / 30 / 20 (chính) | **68,0 %** |
| 60 / 30 / 10 | 68,9 % |

Cách đọc chặt (chỉ hạng mục ≥ 0,9 tính là đạt): L1 4/6, L2 1/5, L3 3/5 →
**51,3 %**. Đây là con số nên dùng nếu câu hỏi là "đã tái tạo được paper chưa",
thay vì "đồ án đã đi được bao xa".

## 7. Điểm mạnh thật và chỗ chặn nâng điểm

**Mạnh:** pipeline phương pháp gần đủ; dataset đúng quy mô CVE; CAPEC selection
đúng cả hai phương pháp; T5 đã train và chấm trên fixed test; GUI có generated
flow; kỷ luật ghi sai lệch rất tốt; test xanh.

**Chặn 68 % lên cao hơn:** BLEU CVE-only còn 0,1640 so với 0,7589; chưa có
FLAN-T5-base; chưa có human eval; SBERT chưa truy xuất exploit code; lab mới 1/3.

## 8. Giới hạn của lần đánh giá này

- Trọng số và cách quy partial là phán đoán của người chấm, công bố trước khi
  tính nhưng không phải chuẩn của paper.
- Không chạy lại CAPEC selection, train T5 hay Docker integration; chỉ đọc
  artifact có sẵn và chạy unit test/lint trong phiên.
- `data/processed/reproduction/` hiện đã được build trong checkout từ các raw
  snapshot local; raw snapshots và generated dataset vẫn là artifact lớn ngoài Git.
- Artifact SBERT description (`flow_dataset_stage2_sbert`) không có trong
  checkout này; điểm A4 dựa trên code + báo cáo, không dựa trên file kết quả.
- Không chấm ROUGE riêng; không tính hybrid/CAPEC-conditioned.

## 9. Bằng chứng đã chạy trong phiên này

```text
python -m pytest tests/unit -q --no-header -p no:cacheprovider \
  --basetemp="...\Temp\opencode\pytest-v2a"
→ 354 passed in 31,52 s

python -m ruff check src scripts evaluation tests
→ All checks passed!

python -m ruff format --check src scripts evaluation tests
→ 152 files already formatted
```

Lần chạy pytest đầu tiên thoát mã 1 vì `PermissionError` khi dọn
`...\Temp\pytest-of-.../pytest-current`, không phải test fail; chạy lại với
`--basetemp` riêng thì xanh hoàn toàn.
