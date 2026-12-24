# Stage-2 v2 Kaggle runbook — seed 46

Status: dataset uploaded; train kernel `ttalgies/v2a-t5-stage2-v2-train-only` running.
Kernel train đã clone `main` tại commit `b94a7c5`; eval kernel sẽ clone `main` khi push.

## Khi train COMPLETE

1. Kiểm tra trạng thái:
   ```powershell
   kaggle kernels status ttalgies/v2a-t5-stage2-v2-train-only
   ```
2. Tải output train về:
   ```powershell
   kaggle kernels output ttalgies/v2a-t5-stage2-v2-train-only -p data/external/t5_stage2_v2_train_output
   ```
3. Kiểm tra output có `checkpoint_manifest.json`, `final/model.safetensors`, `final/` và
   `status == COMPLETE`. Nếu thiếu, dừng; không tạo dataset giả.
4. Tạo dataset metadata và upload train output:
   ```powershell
   @'
import json
from pathlib import Path
p = Path("data/external/t5_stage2_v2_train_output/dataset-metadata.json")
p.write_text(json.dumps({
    "title": "V2A Stage2 V2 Seed46 Train Output",
    "id": "ttalgies/v2a-stage2-v2-seed46-train-output",
    "licenses": [{"name": "CC0-1.0"}],
}, indent=2) + "\n", encoding="utf-8")
'@ | python -
   kaggle datasets create -p data/external/t5_stage2_v2_train_output -r tar
   ```
   Nếu dataset đã tồn tại: dùng `kaggle datasets version -p ... -m "stage2 v2 train output" -r tar`.
   Chờ `kaggle datasets status ttalgies/v2a-stage2-v2-seed46-train-output` → `ready`.

## Push và chờ eval

5. Push eval kernel:
   ```powershell
   kaggle kernels push -p notebooks/kaggle/t5_stage2_v2_eval
   kaggle kernels status ttalgies/v2a-t5-stage2-v2-eval-only
   ```
6. Khi `COMPLETE`, tải output:
   ```powershell
   kaggle kernels output ttalgies/v2a-t5-stage2-v2-eval-only -p data/external/t5_stage2_v2_eval_output
   ```
7. Đối chiếu hash/membership và chạy analyzer:
   ```powershell
   python scripts/analyze_stage2_predictions.py `
     --predictions data/external/t5_stage2_v2_eval_output/t5_stage2_v2_test_eval/predictions.jsonl `
     --metrics data/external/t5_stage2_v2_eval_output/t5_stage2_v2_test_eval/metrics.json `
     --assignments data/external/stage2_v2_seed46_kaggle_upload/split_assignments.jsonl `
     --expected-split test `
     --out reports/execution/stage2-v2-test-metrics-breakdown.json
   ```
   Lưu ý tên thư mục `t5_stage2_v2_test_eval` tùy output kernel; kiểm tra file thực tế.

## Quy tắc trung thực

- Chỉ cập nhật `paper-alignment-matrix.md` lên `COMPLETE` sau khi:
  - train kernel `COMPLETE` và có checkpoint manifest/hashes;
  - eval kernel `COMPLETE`, 2.112/2.112 prediction thuộc test seed 46;
  - metrics và hash được lưu vào `reports/execution/`;
- Không tune lại seed 46 sau khi chấm; nếu kết quả thấp vẫn báo cáo thật (kèm baseline,
  unique output, phase breakdown).
- Nếu kernel lỗi (OOM/NaN/queue), ghi log lỗi; không giả artifact.
