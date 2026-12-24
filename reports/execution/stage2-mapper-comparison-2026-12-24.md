# Stage-2 technique → ExploitDB mapper comparison — 2026-12-24

Mục tiêu: so sánh TF-IDF và Word2Vec cho bước map technique → mô tả ExploitDB
(§2.3 p.7), chỉ dùng metadata/description, không tải hoặc chạy mã exploit.

## Đầu vào

- Technique: 665 technique duy nhất trích theo thứ tự phase/step từ 55.420 dòng
  flow T8 (`data/external/stage2_split_kaggle/flow_{train,validation,test}.jsonl`).
- ExploitDB: `data/external/exploitdb/metadata.jsonl` (46.710 description; SHA-256
  `be51bb83…f7f3f`), không có source code.
- Code: `scripts/compare_exploit_mappers.py`.
- Artifact: `reports/execution/stage2-mapper-comparison.json`.

## Kết quả

| Mapper | Coverage | Cosine mean | Median | Min | Max |
|---|---:|---:|---:|---:|---:|
| Word2Vec (sg=1, 100d, window 5, 10 epoch, seed 42) | 665/665 (100%) | 0,8778 | 0,8804 | 0,7766 | 0,9884 |
| TF-IDF (unigram+bigram, sublinear TF) | 665/665 (100%) | 0,1307 | 0,1189 | 0,0270 | 0,3885 |

- Top-1 trùng exploit ID giữa hai mapper: **6/665 = 0,0090 (0,90%)**.
- Top-1 trùng description: 6/665.

## Diễn giải

- TF-IDF phủ 100% nhưng cosine rất thấp vì technique và mô tả ExploitDB thường
  không dùng chung từ vựng; Word2Vec cho điểm tương đồng ngữ nghĩa cao hơn nhiều.
- Hai mapper chọn cùng exploit chỉ 0,90% trường hợp → lựa chọn mapper ảnh hưởng
  lớn đến target Stage 2.
- Đây chỉ là so sánh similarity văn bản, **không** phải bằng chứng mapping đúng
  CVE→exploit hay chất lượng exploit. Protocol v2 vì vậy chọn Word2Vec theo paper,
  dùng split nhóm mới seed 46 và ghi nhận đây là semantic candidate mapping.

## Vì sao dùng cho Stage-2 v2

`scripts/build_stage2_v2_dataset.py` dùng mapper Word2Vec trên cùng 665 technique
và 46.710 description, rồi thay từng technique bằng description tương ứng trong
`target_exploit_flow` (giữ nguyên thứ tự phase/step). TF-IDF vẫn là comparator
được lưu trong artifact này.
