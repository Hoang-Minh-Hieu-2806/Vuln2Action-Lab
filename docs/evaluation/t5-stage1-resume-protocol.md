# Stage 1 — resume đúng từ step 3000

> Historical session notes (cập nhật trạng thái cuối 2026-12-25): seed 42–46 đều CLOSED;
> seed 45 đã chấm BLEU 0,1080 / ROUGE-L 0,2601 (provenance lịch sử, không dùng làm test chuẩn).
> Nguồn trạng thái hiện tại: `docs/evaluation/split-registry.md`.

Registry holdout duy nhất: `docs/evaluation/split-registry.md` (seed 42–46 CLOSED; không chạy lại test đã chấm).

## Điểm xuất phát

Không resume từ `final/` (step 3235) vì thiếu optimizer/scheduler/RNG. Dùng
`checkpoint-3000` từ kernel `phamquang0606/v2a-t5-group-split-train-only`:

- `global_step = 3000`, `epoch = 4,637`, `max_steps = 32350`.
- Có `model.safetensors` (891.644.712 B), `optimizer.pt` (1,78 GB), `scheduler.pt`,
  `rng_state_0/1.pth`, `trainer_state.json`, tokenizer.
- Dataset Kaggle: `phamquang0606/v2a-stage1-resume-cp3000`.

Ghi đúng: **resume từ checkpoint step 3000 (epoch 4,64)** — KHÔNG phải "từ epoch 6".

## Split đánh giá mới

Test seed 42 (T8 stage 1) và seed 43 (stage 2) đã tiêu → tạo split **seed 44**:

- 171 group, `GROUP_DISJOINT`, overlap 0.
- Manifest SHA-256: `73818dae4f0cf8a08764d149fabd981e926afb402df374ecb86ef62d948e06f0`.
- train **46.440** / validation **3.628** / test **5.352**.
- Dataset Kaggle: `phamquang0606/v2a-stage1-seed44-split`.

## Cấu hình resume

| Hạng mục | Giá trị |
|---|---|
| Lệnh | `train_t5.py --resume-from-checkpoint <checkpoint-3000>` |
| Lịch / dừng | `num_train_epochs=50`, `stop_after_epoch=10` (~5,36 epoch thêm) |
| Ước tính GPU | ~8 h, nằm trong giới hạn **11,5 h** yêu cầu |
| Target | `target` (full flow), 512/512 |
| Precision | FP32, 2×T4 DDP, batch 8 × grad 4 |
| Không | fp16, load_best_model_at_end, đụng test seed 42/43 |

Lưu ý: split seed 44 có 46.440 dòng train → `total_steps=36300`, `warmup_steps=3630`
(ghi trong `training_config.json` của run resume). Lịch LR được tính lại theo dataset mới,
không phải giữ `max_steps=32350` của split T8 cũ. Resume vẫn dùng đúng optimizer/scheduler
từ `checkpoint-3000`, nhưng `step 7260 = epoch 10` là trên split seed 44.

## Kết quả fixed test (5.352 rows, chấm đúng 1 lần)

Kernel `ttalgies`/`phamquang0606/v2a-t5-stage1-resume-eval-only` version 1 `COMPLETE`.
Artifact: `data/external/t5_stage1_resume_eval_output/`; metrics SHA-256
`0b08dea9…508304`, predictions SHA-256 `d8dc88fd…fae8cb`. Đối chiếu: 5.352 CVE id
đều thuộc test seed 44, 0 train / 0 validation.

| Metric | Giá trị |
|---|---:|
| BLEU | **0,1390** |
| BLEU corpus | 0,1412 |
| ROUGE-1 F1 | 0,3976 |
| ROUGE-2 F1 | 0,1557 |
| ROUGE-L F1 | **0,2563** |
| Unique predictions | 38 / 5.352 |

Seed-44 test là holdout **khác** với seed-42 T8 test (8.303 rows, BLEU 0,1640) →
**không so trực tiếp**, không kết luận resume tốt hơn/kém hơn. Không paper-comparable,
không human evaluation, không tune lại trên test đã chấm.

## Notebook

| Notebook | Vai trò |
|---|---|
| `notebooks/kaggle/t5_stage1_resume/` | resume train-only; lưu `final/` + manifest; in `TRAIN_OUTPUT_READY` |
| `notebooks/kaggle/t5_stage1_resume_eval/` | eval-only trên test seed 44 đúng 1 lần (chạy sau khi có checkpoint output) |

## Thứ tự

```powershell
# dataset split + checkpoint đã upload lên phamquang0606
kaggle kernels push -p notebooks/kaggle/t5_stage1_resume
# đợi COMPLETE + TRAIN_OUTPUT_READY

# tạo dataset từ /kaggle/working/t5_stage1_resume_outputs
# -> phamquang0606/v2a-stage1-resume-output

kaggle kernels push -p notebooks/kaggle/t5_stage1_resume_eval
```

## Session 2 — resume tiếp từ step 7000

Test seed 44 đã chấm xong → holdout mới **seed 45**: 171 group, `GROUP_DISJOINT`,
manifest SHA-256 `1a6834f0330fc4458132abaa06e5db8522befa5e27c1518b503bfa4df857efff`,
train 52.280 / validation 1.591 / test 1.549.

- Checkpoint nguồn: `checkpoint-7000`, `global_step=7000`, `epoch=9,642`, có optimizer/scheduler/RNG.
- Dataset: `phamquang0606/v2a-stage1-seed45-split` + `phamquang0606/v2a-stage1-resume-cp7000`.
- Notebook: `notebooks/kaggle/t5_stage1_resume2/` — lịch vẫn 50 epoch, `stop_after_epoch=16`
  (~6,36 epoch, dự kiến ~11 h, nằm trong giới hạn **11,5 h/session**).
- Seed 45 test chỉ dùng khi chấm cuối, không tune; seed 42/43/44 đã tiêu.

## Session 3 — resume từ step 12000 sau khi session 2 timeout

Session 2 bị Kaggle cancel ở ~43.059 s (12 h) khi đang epoch ~14,93, trước khi đạt epoch 16.
Tuy nhiên `save_steps=1000` đã lưu `checkpoint-12000`: `global_step=12000`, `epoch=14,688`,
`max_steps=40850`, kèm optimizer/scheduler/RNG — dùng để resume chính xác tiếp.

- Dataset: `phamquang0606/v2a-stage1-resume-cp12000` + `phamquang0606/v2a-stage1-seed45-split`.
- Notebook: `notebooks/kaggle/t5_stage1_resume3/` — lịch 50 epoch, output
  `/kaggle/working/t5_stage1_resume3_outputs`.
- **Lỗi đã xảy ra**: bản push đầu tiên vẫn giữ `stop_after_epoch=16` do thay thế chuỗi hỏng.
  Kernel `COMPLETE` nhưng chỉ đi từ epoch 14,688 → **16,0** (`global_step=13072`),
  không phải 20 như dự kiến. Manifest status `COMPLETE`, final weights SHA-256
  `fe512b31…f1541`. Checkpoint `checkpoint-13000` (epoch 15,912, step 13000, có
  optimizer/scheduler/RNG) là điểm resume chính xác tiếp theo.
- Đã sửa notebook thành `stop_after_epoch=20`; session 4 sẽ chạy từ `cp13000` → epoch 20
  (~4,1 epoch, dự kiến ~9 h). Seed-45 test vẫn chưa từng được chấm → giữ làm holdout cuối.

## Session 4 — resume từ step 13000 tới epoch 20

Session 3 chạy xong nhưng do lỗi `stop_after_epoch=16` nên chỉ đi từ epoch 14,688 → 16,0.
`checkpoint-13000` (epoch 15,912, step 13000) có optimizer/scheduler/RNG là điểm xuất phát.

- Dataset: `phamquang0606/v2a-stage1-resume-cp13000` + `phamquang0606/v2a-stage1-seed45-split`.
- Notebook: `notebooks/kaggle/t5_stage1_resume4/` — `stop_after_epoch=20`
  (~4,1 epoch, dự kiến ~9 h ≤ 11,5 h), output `/kaggle/working/t5_stage1_resume4_outputs`.
  Version 2 (epoch 21) đã bị cancel; cấu hình epoch 20 được push lại thành version 3.
- Seed-45 test vẫn chưa chấm; giữ làm holdout cuối. Không dùng lại seed 42/43/44.

## Session 5 — tiếp tục trên `ttalgies`, từ step 16000 → epoch 26

Artifact từ `results.zip` người dùng tải về xác nhận kernel resume4 thực ra `COMPLETE`
(manifest `status=COMPLETE`, `global_step=16340`, `epoch=20,0`, `stop_after_epoch=20`) dù CLI
báo `CANCEL_ACKNOWLEDGED`. `checkpoint-16000` có optimizer/scheduler/RNG
(`epoch=19,584`, `loss=0,0352`) là điểm resume chính xác.

- Dataset: `ttalgies/v2a-stage1-seed45-split` + `ttalgies/v2a-stage1-resume-cp16000`.
- Notebook: `notebooks/kaggle/t5_stage1_resume5/` — `stop_after_epoch=25`, `save_steps=500`,
  output `/kaggle/working/t5_stage1_resume5_outputs`. (Ban đầu đặt 26 nhưng dự kiến ~12,5 h
  vượt ngưỡng 11,5 h, nên đã đổi xuống 25 trước khi push version 2.)
- Ước tính: ~5,4 epoch × 817 step × ~8,6 s/step ≈ **9,6 h** — nằm trong **11,5 h**.
  `save_steps=500` vẫn giữ checkpoint dự phòng nếu kernel bị cancel.
- Seed-45 test vẫn chưa chấm; giữ làm holdout cuối.

## Session 6 — resume từ step 20000 → epoch 30

Session 5 hoàn tất epoch 25 (`global_step=20425`, manifest COMPLETE, weights SHA-256
`53773604…c0aa206`). Điểm resume chính xác là `checkpoint-20000`: `epoch=24,480`,
có optimizer/scheduler/RNG.

- Dataset: `ttalgies/v2a-stage1-resume-cp20000` + `ttalgies/v2a-stage1-seed45-split`.
- Notebook: `notebooks/kaggle/t5_stage1_resume6/` — `stop_after_epoch=30`, `save_steps=500`,
  output `/kaggle/working/t5_stage1_resume6_outputs`.
- Ước tính: ~5,5 epoch × 817 step × ~8,6 s/step ≈ **11 h**, nằm trong **11,5 h**.
- Seed-45 test vẫn chưa chấm; giữ làm holdout cuối.

## Kết quả session 6 (đã lấy artifact)

Kernel `ttalgies/v2a-t5-stage1-resume6-only` version 1 `COMPLETE`. Artifact small files:
`data/external/t5_stage1_resume6_output/`.

- Từ step 20000 / epoch 24,4798 → **global_step 24510 / epoch 30,0**.
- `train_runtime = 36184,35 s` (~10,1 h), `train_loss = 0,0006865` (training-fit, không phải test).
- `final/model.safetensors` SHA-256 `cc0619fe…dab9`; manifest `status=COMPLETE`.
- Seed-45 test (1.549 rows) đã được chấm đúng **1 lần** ở mục dưới.
- Vẫn là 30/50 epoch — không paper-comparable.

## Kết quả test seed 45 (chấm đúng 1 lần)

Kernel `ttalgies/v2a-t5-stage1-resume6-eval-only` version 1 `COMPLETE`; artifact:
`data/external/t5_stage1_resume6_eval_output/`. Cấu hình đóng băng: checkpoint epoch 30,
`target-field=target`, 512/512, batch 4, beam 4, FP32, không `--limit`.

| Metric | Giá trị |
|---|---:|
| BLEU | **0,1080** |
| BLEU corpus | 0,2107 |
| ROUGE-1 F1 | 0,3797 |
| ROUGE-2 F1 | 0,1665 |
| ROUGE-L F1 | **0,2601** |

1.549 prediction rows / 1.549 CVE id, tất cả thuộc test seed 45 (0 train/0 val);
56 prediction duy nhất; 1.486/1.549 có đủ 3 phase. Hash: metrics `d7a5461d…3e11acbcf`,
predictions `8dbfb9c3…5bd53f629d2faf718a569ebc24d0da84f94ce`.

Không so trực tiếp với seed 42 (0,1640) hay seed 44 (0,1390) — khác holdout. Không tune
lại sau khi có số; đây là kết quả cuối cùng của Stage 1.

## Quyết định dừng

**Chốt dừng huấn luyện tại epoch 30/50.** Không resume thêm, không tune decoding/epoch/checkpoint
để đuổi BLEU 0,7589 của paper. Lý do: quota Kaggle và ranh giới benchmark — test seed 42/43/44
đã tiêu, seed 45 đã chấm xong một lần. Epoch 30 là trạng thái cuối cùng được bàn giao; mọi số liệu
sau này (nếu có) chỉ được đo trên holdout chưa dùng, không được dùng để chọn cấu hình.

## Nghiêm cấm

- Không gọi đây là "resume từ epoch 6" hay "50 epoch hoàn thành".
- Không tune trên test seed 44 đã chấm.
- Kết quả dù đạt 10/50 vẫn **không paper-comparable** (CAPEC, T4, dữ liệu tự dựng).
