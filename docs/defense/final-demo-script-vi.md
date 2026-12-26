# Kịch bản demo cuối kỳ — Vuln2Action-Lab

Thời lượng đề xuất: 6–8 phút. Mẫu demo chính lấy từ tập test T8: `CVE-2000-1205`, `CVE-1999-0022`, `CVE-2002-2305`, dùng artifact trong `artifacts/test-poc-demo/`. Không gọi mạng ngoài, không dùng CVE thật, không chạy trên production. Không khởi động Docker; chỉ trình bày artifact lab cũ như kết quả lịch sử nếu còn thời gian.

## 1. Chuẩn bị (30 giây)

Tại thư mục repository, mở PowerShell:

```powershell
python scripts/verify_demo_freeze.py
```

Verifier phải trả verdict `SIMULATED` và provider `rule_based`. Nếu verifier lỗi, bỏ phần artifact freeze và báo lỗi; không sửa artifact.

## 2. Ba mẫu test: flow + reference exploit + PoC (2 phút)

Lần lượt mở `artifacts/test-poc-demo/<CVE>/` và chỉ ra:

| Vai trò | CVE | CAPEC | File chính | Kết quả trên mini-lab |
|---|---|---|---|---|
| Làm tốt | CVE-2000-1205 | CAPEC-588 DOM-Based XSS | `flow_model_generated.txt`, `exploit_reference_cve.txt`, `poc_draft_cve.json` | `UNENCODED_REFLECTION_OBSERVED` |
| Trung bình | CVE-1999-0022 | CAPEC-540 Overread Buffers | `flow_model_generated.txt`, `exploit_reference.txt`, `poc_draft.json` | không chạy (không có probe riêng an toàn) |
| Thất bại | CVE-2002-2305 | CAPEC-7 Blind SQL Injection | `flow_model_generated.txt`, `exploit_reference_cve.txt`, `poc_draft_cve.json` | `SQL_ERROR_SIGNATURE_OBSERVED` |

Phải nói rõ:

- `split: test` đối chiếu từ `data/external/t8_group_split/split_assignments.jsonl`.
- Flow là `MODEL_GENERATED` (checkpoint `ttalgies/v2a-t8-train-output/final`).
- Exploit code là reference template/probe read-only (`GENERATED_TEMPLATE`), không phải exploit chạy được cho CVE thật; PoC draft để `NOT_EXECUTED`, `STATIC_ONLY`.
- `CVE-2021-44228` (saved inference của GUI) không nằm trong bộ 55.420 dòng T8, nên không dùng làm mẫu test.

## 3. Mini-lab localhost và probe read-only (1–2 phút)

```powershell
python scripts/run_mini_lab_probes.py
```

Kỳ vọng:

- CVE-2000-1205: `[200]` → `RESULT: UNENCODED_REFLECTION_OBSERVED`.
- CVE-2002-2305: cả `agentname` và `agentpassword` trả `500`, marker `sqlite` → `RESULT: SQL_ERROR_SIGNATURE_OBSERVED`.
- CVE-1999-0022: không chạy.

Mở `artifacts/test-poc-demo/lab_verification.json`, chỉ ra `lab_type: SYNTHETIC_MINI_LAB`, `real_cve_reproduced: false`, target `http://127.0.0.1:18080`. Lab là app Flask tổng hợp (`labs/mini-lab-test-set/app.py`), tự tắt sau khi chạy. Nói rõ: probe chạy được trên app tổng hợp, **không** chứng minh CVE thật khai thác được.

## 4. GUI reference flow (1 phút, tùy chọn)

Chạy reference-only để không nạp checkpoint:

```powershell
python gui/app.py --checkpoint .\checkpoint-disabled --port 5000
```

Mở `http://127.0.0.1:5000`; trang mặc định mở sẵn `CVE-2000-1205` (mẫu test T8, cùng `CVE-1999-0022`, `CVE-2002-2305`). Có thể nhập `CVE-2024-0001` nếu muốn chỉ fixture minh họa cơ chế GUI, **không phải mẫu test T8**. Chỉ rõ:

- Với CVE test T8: badge `T8 test (group-disjoint, seed 42)` và nguồn local; flow hiển thị là reference workflow tĩnh, không phải T5-generated; PoC/exploit code là template `NOT_EXECUTED`.
- Với `CVE-2024-0001`: CVE/CAPEC và score là selection trên fixture nhỏ.
- Saved inference của GUI là `CVE-2021-44228`, cũng không thuộc T8.

Dừng server bằng Ctrl+C.

## 5. Metrics và đối chiếu paper (2 phút)

Mở `reports/execution/paper-alignment-matrix.md`, `docs/bao-cao-do-an-vi.md` (mục 5.2, 5.4) và `reports/execution/t8-test-per-group-analysis.json`.

Phải nói chính xác:

- Paper Table 5 T5 BLEU 0,7589; đồ án T8 group-test BLEU 0,1640, ROUGE-L F1 0,2808, 8.303 mẫu test, 18 output khác nhau, 0/8.303 exact match.
- Theo nhóm: CAPEC-588 tốt nhất (BLEU 0,4995); CAPEC-540 và CAPEC-7 thấp dù nhận đúng nhãn cao; nhóm nhỏ thất bại. Kết quả chỉ là điểm số, không gợi ý bước khai thác đúng.
- CAPEC 87/100 là benchmark vòng tròn; bộ độc lập 21 trường hợp quá nhỏ.
- Stage 2 v2 seed 46 (BLEU 0,1605 / ROUGE-L 0,2259) thấp hơn baseline đa số 0,5708/0,6055; seed 43 cũ 0,2817/0,3711; đều là task khác, không so trực tiếp Stage 1.
- Human evaluation N=0; FLAN-T5-base đã train xong trên T8 nhưng eval đang QUEUED, chưa có kết quả; phép đo CPU rule-based riêng không tương đương A100.

## 6. Lab artifact tùy chọn (30 giây)

Có thể mở `artifacts/demo/cve-001/evidence/report.md` để chỉ ra toy lab vulnerable/patched validator cũ. Gọi đúng phạm vi: artifact lịch sử của lab cô lập, không phải kiểm chứng T5 hay CVE thật. Không tráo với `artifacts/demo/final-cve001-20261123T065251Z/` (SIMULATED, đã freeze).

## Screenshot checklist

- Ba thư mục `artifacts/test-poc-demo/<CVE>/` và manifest có nhãn `split: test`, `GENERATED_TEMPLATE`, `NOT_EXECUTED`, `STATIC_ONLY`.
- Output mini-lab + `lab_verification.json` có `SYNTHETIC_MINI_LAB`, `real_cve_reproduced: false`.
- Ma trận paper-alignment và bảng kết quả T5 theo nhóm.
- Nếu mở GUI: nhãn `Reference execution flow`, generation unavailable.

## Khôi phục khi lỗi

- Nếu cổng 18080 bận, tắt app đang chiếm cổng hoặc sửa `PORT` trong `scripts/run_mini_lab_probes.py`; không đổi sang target ngoài loopback.
- Nếu cổng 5000 bận, dùng `--port 5050`.
- Nếu GUI báo dataset incomplete, bỏ phần GUI; không chạy dataset builder.
- Nếu verifier frozen demo lỗi, không sửa hash/artifact; trình bày limitations từ báo cáo.

## Câu limitations bắt buộc

“Đây là prototype bám theo một số stage của paper. Ba mẫu demo là CVE thuộc tập test T8, có flow do T5 sinh và reference template/PoC read-only có nhãn, không phải exploit chạy được cho CVE thật. Hai probe chỉ chạy trên mini-lab tổng hợp localhost, không chứng minh CVE thật khai thác được. Kết quả T5 trên test chia theo nhóm thấp hơn paper và có hiện tượng lặp đầu ra. Chúng tôi đã train FLAN-T5-base trên T8 nhưng chưa có kết quả eval; chưa tái hiện resource A100 hay đánh giá 3 chuyên gia.”
