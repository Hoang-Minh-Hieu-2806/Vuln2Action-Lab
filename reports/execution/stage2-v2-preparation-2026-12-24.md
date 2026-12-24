# Stage-2 v2 preparation — 2026-12-24

> Update 2026-12-25: train + eval seed 46 đã COMPLETE. Kết quả test 2.112 dòng:
> BLEU 0,1605 / ROUGE-L 0,2259, thấp hơn majority-reference baseline
> 0,5708/0,6055; 15 output / 17 reference; 744/2.112 output thiếu phase Exploit.
> Chi tiết: `reports/execution/stage2-v2-eval-report-2026-12-25.md`,
> `stage2-v2-training-report-2026-12-25.md`, `stage2-v2-test-metrics-breakdown.json`.

Mục tiêu: đóng các gap implementation của Stage 2 (§2.3 p.7) bằng code local + protocol
rõ ràng trước khi train/eval trên Kaggle. Không tuyên bố COMPLETE trước khi có artifact test.

## Đã làm local

1. **Technique extraction/ordering**
   - `generation/flow_dataset.py`: thêm `extract_techniques` (phase order
     Explore→Experiment→Exploit, giữ thứ tự step/technique, dedup lần đầu) và
     `row_techniques`; `build_flow_row` lưu `techniques_by_phase`.
   - `enrich_flow_row` thêm `target_exploit_flow`: thay từng technique bằng mô tả
     ExploitDB đầy đủ, giữ step description và thứ tự; các target cũ giữ nguyên
     để không phá artifact seed 43.
2. **TF-IDF vs Word2Vec**
   - `mapping/exploit.py`: thêm `TfidfExploitMapper`; export trong `mapping`.
   - `scripts/map_techniques_exploitdb.py`: thêm `--mapper tfidf` và dùng
     `row_techniques` để lấy technique theo thứ tự.
   - `scripts/compare_exploit_mappers.py` chạy trên 665 technique × 46.710 description:
     W2V cosine mean 0,8778; TF-IDF 0,1307; top-1 agreement 6/665 = 0,90%.
     Artifact: `reports/execution/stage2-mapper-comparison.json`,
     `reports/execution/stage2-mapper-comparison-2026-12-24.md`.
3. **Dataset + split seed 46**
   - `scripts/build_stage2_v2_dataset.py`: enrich bằng W2V, ghi target
     `target_exploit_flow`, gọi `build_group_split` seed 46.
   - Kết quả: 55.420 dòng; **51.299 train / 2.009 validation / 2.112 test**;
     172 group; 176 CAPEC/target; `GROUP_DISJOINT`, 0 overlap.
   - Manifest SHA-256 `673531308f514afc14b1ae81bdd13c4152a405f129f3506b97f3d35d21e00afe`.
   - Target words: mean 206,1; P50 196; P90 349; max 564.
   - Test seed 46 có 17 CAPEC / 17 reference text khác nhau; top-1 reference chiếm
     55,11%, top-5 chiếm 89,35%. Majority-reference baseline (chưa có model) đạt
     BLEU 0,5708 / ROUGE-L 0,6055 — dùng làm mốc so sánh, không phải kết quả model.
     Artifact: `reports/execution/stage2-v2-seed46-test-reference-baseline.json`.
   - Local full dataset: `data/external/stage2_v2_seed46_kaggle/` (gitignored);
     Kaggle upload projection (185 MB): `data/external/stage2_v2_seed46_kaggle_upload/`.
   - Report: `reports/execution/stage2-v2-dataset-report.json`.
4. **Notebooks**
   - `notebooks/kaggle/t5_stage2_v2_train/` — train-only, clone `main`, target
     `target_exploit_flow`, max input/target 512, batch 4 × 2 GPU × grad 8,
     FP32, `--stop-after-epoch 5`, output manifest.
   - `notebooks/kaggle/t5_stage2_v2_eval/` — eval-only, chấm test seed 46 đúng 1 lần.
   - `scripts/train_t5.py` và `scripts/evaluate_t5.py` chấp nhận `target_exploit_flow`.
5. **Tests**
   - `test_flow_dataset.py`: thêm test extractor + `target_exploit_flow`.
   - `test_tfidf_exploit_mapper.py`: mapper mới.
   - `test_stage2_v2_dataset.py`: smoke build dataset + split seed 46.
   - Targeted run: 27 passed (chỉ test các module liên quan).

## Bước tiếp theo cần Kaggle

1. Upload/version dataset `data/external/stage2_v2_seed46_kaggle_upload/` lên
   `ttalgies/v2a-stage2-v2-seed46-split` (dùng `dataset-metadata.json`, `kaggle datasets create/version`).
2. Push kernel train `ttalgies/v2a-t5-stage2-v2-train-only`; chờ `TRAIN_OUTPUT_READY`.
3. Tạo dataset `ttalgies/v2a-stage2-v2-seed46-train-output` từ output kernel.
4. Push kernel eval `ttalgies/v2a-t5-stage2-v2-eval-only`; chờ `EVAL_OUTPUT_READY`.
5. Tải artifact về `data/external/t5_stage2_v2_full_eval_output/`, đối chiếu membership test
   seed 46 + hash manifest, rồi mới cập nhật matrix/report. Nếu artifact không có hoặc
   lỗi, giữ trạng thái chưa COMPLETE.

## Chưa làm / không tuyên bố

- Chưa train/eval v2; chưa có metric BLEU/ROUGE cho seed 46.
- Mapping vẫn là semantic similarity, không phải verified CVE→exploit mapping.
- Chưa chạy human evaluation (N=0).
- Không tạo exploit code thật; chỉ metadata/description.
