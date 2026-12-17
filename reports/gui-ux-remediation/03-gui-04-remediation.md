# 03 — GUI-04 Remediation (T5 generation only by explicit configuration)

## Finding (D.0, High)

- `create_app()` tự chọn `DEFAULT_T5_CHECKPOINT` khi không có `--checkpoint`/`V2A_GUI_CHECKPOINT`;
  đường dẫn mặc định tồn tại trên đĩa (891 MB `model.safetensors`).
- `T5Generator` được khởi tạo ngay trong `create_app`, và lazy-load/inference xảy ra ở request đầu
  tiên (`generate_flow`), đồng bộ, không loading/timeout.
- Help text `--checkpoint` và docs nói GUI “read-only/reference-only” khi không truyền checkpoint —
  trái với code.
- Workaround D.0 (`--checkpoint .\missing-checkpoint`) không phải giải pháp cuối.

## Root cause

`gui/app.py` (C.4.1) có:

```python
requested = checkpoint_path or os.environ.get("V2A_GUI_CHECKPOINT")
candidate = Path(requested) if requested else DEFAULT_T5_CHECKPOINT
...
generator = T5Generator(checkpoint=candidate)
```

⇒ default auto-wiring + import/construct trong mọi checkout có checkpoint mặc định.

## Patch (GUI-only)

`gui/app.py` `create_app()` (khoảng dòng 318-360):

- `enable_generation=False` → `generator=None`, `GENERATOR_MODE="disabled"` (hard off; dùng cho test
  và demo không T5).
- `generator` được inject tường minh → `enabled_injected` (không đổi hành vi test cũ).
- Ngược lại chỉ đọc **explicit** `checkpoint_path` hoặc `$V2A_GUI_CHECKPOINT`:
  - không có cả hai → `generator=None`, `GENERATOR_MODE="reference_only"`; **không import**
    `vuln2action.generation.t5`, **không** dùng `DEFAULT_T5_CHECKPOINT`.
  - có explicit path nhưng thư mục/`model.safetensors` thiếu → `unavailable_checkpoint` +
    `GENERATOR_ERROR`; **không fallback** sang checkpoint mặc định.
  - explicit path hợp lệ → import `T5Generator` trong `try/except ImportError/Exception`; lỗi
    dependency/khởi tạo → `unavailable_dependency` / `unavailable_error`, GUI vẫn chạy reference-only.
- `DEFAULT_T5_CHECKPOINT` chỉ còn là tên compatibility, có comment nói rõ **không được dùng để
  auto-enable**; không xóa path/không đụng checkpoint trên đĩa.
- `GENERATOR_MODE`/`GENERATOR_ERROR` lưu vào `app.config`; `/health` trả `generator` mode và
  `generator_available` (không lộ checkpoint path).
- Generation view unavailable dùng `generator_error` hoặc thông điệp reference-only rõ ràng; không
  giả lập model inference.
- `--checkpoint` help text cập nhật: chỉ explicit mới bật generation; không có thì reference-only và
  không load checkpoint.
- `docs/gui-report-vi.md` + README cập nhật đúng hành vi; bỏ workaround “missing-checkpoint” khỏi
  hướng dẫn demo.

Lưu ý kỹ thuật: khi explicit checkpoint hợp lệ, `T5Generator(checkpoint=...)` vẫn được khởi tạo
trong `create_app` (constructor chỉ lưu path theo thiết kế T5 hiện có; weight loading/inference vẫn
lazy ở `generate_flow`). Đây là **explicit mode**, không phải reference/demo mode. D.1 không chạy
load/inference thật.

## Test (spy chứng minh không load T5)

`tests/unit/test_gui_remediation.py`:

- `test_default_mode_never_imports_or_constructs_t5`
  - `monkeypatch.delenv("V2A_GUI_CHECKPOINT")`;
  - `monkeypatch.setattr(gui_app, "DEFAULT_T5_CHECKPOINT", <tmp checkpoint có model.safetensors>)`;
  - chèn module giả `vuln2action.generation.t5` với `T5Generator` **raise AssertionError** nếu bị
    construct;
  - spy `builtins.__import__` ghi nhận mọi lần import `vuln2action.generation.t5`;
  - `create_app(DATASET)` + `/health` + `/api/analyze` + `POST /analyze`;
  - assert `generator == "reference_only"`, `generator_available is False`, generation
    `unavailable/unavailable`, reason “Reference-only mode…”, `imports == []`,
    `constructed == []`.
- `test_explicit_checkpoint_enables_spy_generator` — spy generator được construct đúng 1 lần,
  `/health` `enabled_explicit`, API generation `generated`, HTML có “Generated flow (t5) — observed
  model output, not validated”.
- `test_explicit_env_checkpoint_is_honoured` — `$V2A_GUI_CHECKPOINT` explicit ⇒ construct đúng path.
- `test_missing_explicit_checkpoint_does_not_fall_back_to_default` — explicit path thiếu, default
  checkpoint có tồn tại ⇒ vẫn `unavailable_checkpoint`, spy không construct, HTML hiển thị lý do.
- `test_enable_generation_false_disables_even_with_checkpoint` — `enable_generation=False` + env +
  checkpoint ⇒ `disabled`, không construct.
- `test_incomplete_explicit_checkpoint_is_unavailable` — thư mục không có `model.safetensors` ⇒
  `unavailable_checkpoint`.
- Test cũ `test_gui_checkpoint_from_env` (fixture generator giả) vẫn pass.

## Kết quả

- 6 test GUI-04 mới pass; toàn bộ scope D.1 **330 passed / 0 failed / 0 skipped / 0 deselected**.
- Không chạy T5 constructor/load/inference thật; mọi kiểm chứng bằng spy/module giả.
- `/health` runtime trong checkout: `"generator": "disabled"` (test app dùng
  `enable_generation=False`) hoặc `"reference_only"` (chạy `python gui/app.py` mặc định).

**Trạng thái: FIXED** (source + spy test). Reference/demo mode không tự dò, không tự nạp, không tự
khởi tạo model; generation chỉ bật qua explicit configuration và trạng thái unavailable được hiển
thị rõ.
