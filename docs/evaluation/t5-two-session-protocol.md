# T5 stage 1 — tách train và evaluate thành 2 phiên

## Vấn đề

Notebook gộp (`notebooks/kaggle/t5_group_split_retrain/`) train xong rồi evaluate trong **cùng một kernel**. Nếu evaluation bị timeout, kernel bị kill trước khi `metrics.json`/`predictions.jsonl` được ghi → output trống, không có checkpoint để chạy tiếp. Đây là lỗi đóng gói output, không phải lỗi train.

## Nguyên tắc

| Phiên | Việc | Output bắt buộc |
|---|---|---|
| 1 — train only | Chỉ train, **không** gọi `evaluate_t5.py`, không chấm test | `checkpoint_manifest.json` (`status = COMPLETE`), `final/model.safetensors`, `final/config.json`, tokenizer, `training_config.json`, `group_split_check.json` |
| 2 — eval only | Chỉ load checkpoint từ dataset output của phiên 1, chấm test **đúng 1 lần** | `eval_status.json` (`status = COMPLETE`), `predictions.jsonl`, `metrics.json`, `eval_manifest.json`, `group_split_test_metrics.json` |

Không tune decoding/epoch/checkpoint trên test. Test split được cố định bởi group-split manifest.

## Thay đổi code

### `scripts/train_t5.py`

- Sau `trainer.train()`: `barrier()` → `trainer.save_model(final)` + tokenizer → `_write_output_manifest()`.
- `checkpoint_manifest.json` ghi **SHA-256 và bytes** của từng file bắt buộc, kèm `global_step`, `epoch`, số dòng train/validation.
- In `TRAIN_OUTPUT_READY <dir>` để nhận diện output hoàn chỉnh.
- Nếu thiếu weights/tokenizer → `SystemExit`, không báo thành công.

### `scripts/evaluate_t5.py`

- Ghi `eval_status.json = RUNNING` **trước** vòng lặp.
- Ghi `predictions.jsonl` **theo từng batch** + `flush()` + cập nhật `rows_written` — timeout vẫn còn output để kiểm tra.
- Kết thúc: `eval_status.json = COMPLETE`, `eval_manifest.json` (hash của metrics/predictions/status), in `EVAL_OUTPUT_READY`.
- Không có dòng nào → status `FAILED`, exit lỗi thay vì chia cho 0.

## Notebook mới

| Notebook | Vai trò |
|---|---|
| `notebooks/kaggle/t5_group_split_train/kaggle_t5_group_split_train.ipynb` | Train only. `--save-steps 1000`, `--eval-steps 100000`, FP32, 2×T4, `stop_after_epoch=5`, lịch 50 epoch |
| `notebooks/kaggle/t5_group_split_eval/kaggle_t5_group_split_eval.ipynb` | Eval only. Đọc `checkpoint_manifest.json` từ dataset input, rebuild test rows, chấm đúng 1 lần |

Kernel metadata tương ứng nằm cùng thư mục. `dataset_sources` của eval có thêm `alexdannguyen/v2a-t8-train-output` — **thay bằng dataset thật do phiên 1 tạo** nếu owner khác.

## Thứ tự chạy trên Kaggle

```powershell
# 1. Push và chạy phiên train
kaggle kernels push -p notebooks/kaggle/t5_group_split_train
# đợi status COMPLETE, log có TRAIN_OUTPUT_READY

# 2. Tạo dataset output từ /kaggle/working/t5_group_split_outputs của phiên 1
#    (ví dụ: alexdannguyen/v2a-t8-train-output), cập nhật kernel-metadata.json của eval

# 3. Push và chạy phiên eval
kaggle kernels push -p notebooks/kaggle/t5_group_split_eval
# đợi status COMPLETE, log có EVAL_OUTPUT_READY

# 4. Lấy artifact
kaggle kernels output <owner>/v2a-t8-group-split-eval -p data/external/t8_group_split_outputs
```

## Trạng thái hiện tại

Code và notebook **đã sẵn sàng**, nhưng Kaggle output vẫn **BLOCKED**: credential hiện tại không truy cập được tài nguyên `alexdannguyen` (`403` / `Permission denied`). Không có metric group-split nào được tạo hoặc ước lượng trong tài liệu này. Xem `reports/execution/t8-group-split-retrain-report.md` mục 7.
