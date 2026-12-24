# FINAL DEMO GUIDE — Vuln2Action-Lab

Tài liệu hướng dẫn demo đồ án với luồng static E2E trên GUI: **một CVE thật → phân tích → mapping CWE/CAPEC → workflow có provenance → action review/preflight → evidence có kiểm tra toàn vẹn → export JSON/Markdown**.

> Phạm vi: demo này **không chạy Docker, không start container, không khai thác exploit, không chạy inference T5** trừ khi người trình bày chủ động bật checkpoint. Mọi thứ hiển thị là static analysis, reference workflow và simulated/static evidence.
>
> **Lưu ý đồng bộ (2026-12-24):** GUI mặc định và kịch bản chính thức dùng mẫu test **T8 seed 42 đã xác minh** (`CVE-2000-1205`, `CVE-1999-0022`, `CVE-2002-2305`) qua `evaluation/datasets/demo_t8_test.json`, `docs/defense/final-demo-script-vi.md` và `artifacts/test-poc-demo/`. File `demo_seed45_test.json` cũ (`CVE-2023-40299`, `CVE-2021-27780`) chỉ còn là lịch sử: seed 45 **PROVENANCE_UNVERIFIED** và khi đối chiếu `split_assignments.jsonl` của T8 seed 42 thì cả hai **thuộc train**; không trình bày chúng là mẫu test đã xác minh.

---

## 1. Cách khởi động GUI

Từ thư mục repository `Vuln2Action-Lab`:

```powershell
pip install -e ".[gui]"
python gui/app.py
```

Mở trình duyệt tại: `http://127.0.0.1:5000/demo/workspace`

- Mặc định GUI nạp `evaluation/datasets/demo_t8_test.json`: 3 CVE được chọn từ **T8 seed-42 test split** (không dùng để train) làm mẫu demo, trang mở sẵn `CVE-2000-1205` và gợi ý `CVE-1999-0022`, `CVE-2002-2305`; kết quả có badge `T8 test (group-disjoint, seed 42)`.
- `--demo-benchmark <file.json>` ghi đè file mẫu test mặc định (main benchmark vẫn thắng nếu trùng CVE id).
- Nhập CVE bất kỳ: CVE ngoài dữ liệu local có thể tra NVD trực tiếp bằng `--nvd-lookup` (hoặc `V2A_ENABLE_NVD_LOOKUP=1`); nếu không tra được, dán mô tả vào ô “Optional description” để phân tích như input chưa xác minh (`description_only`, provider `user_input`), không tự sinh metadata CVE/CWE.
- Mọi run demo có workflow đều sinh thêm **PoC draft** và **exploit code reference** dạng văn bản tĩnh, gắn nhãn `NOT_EXECUTED`, không chạy lab/Docker/exploit. Với CVE ngoài `CVE-2021-41773`, workflow là reference template 4 bước suy ra từ mô tả CVE (không phải T5); PoC/exploit code là template theo lớp lỗ hổng (traversal, SQLi, XSS, command injection, auth bypass hoặc baseline HTTP).
- GUI chỉ bind `127.0.0.1` (localhost), các thao tác ghi run bị chặn nếu request đến từ host/Origin khác.
- Muốn đổi cổng: `python gui/app.py --port 5001`.
- Chạy T5 inference thật (tùy chọn, tốn tài nguyên): `python gui/app.py --checkpoint <thư-mục-checkpoint>` hoặc đặt biến môi trường `V2A_GUI_CHECKPOINT`. Không có hai tùy chọn này thì GUI không bao giờ load checkpoint.

## 2. Môi trường và dependency cần thiết

- Python 3.13 + package `vuln2action` cài ở chế độ editable.
- `flask>=3.0` (extra `gui`).
- Dataset retrieval cục bộ tại `data/processed/reproduction` (mặc định).
- Không cần Docker cho luồng demo này.
- Các run demo được lưu tại `artifacts/e2e_runs/` (đã nằm trong `.gitignore`), mỗi run là một thư mục `<run_id>` có `evidence_manifest.json`.

## 3. CVE dùng để demo

Ba CVE, mỗi CVE một vai trò rõ ràng:

| CVE | Vai trò | Split |
|---|---|---|
| `CVE-2000-1205` | Demo **ca tương đối tốt** (CAPEC-588, BLEU 0,4995; ROUGE-L 0,6037) | T8 **test** |
| `CVE-1999-0022` | Demo **ca trung bình** (CAPEC-540, BLEU 0,0709; output lặp) | T8 **test** |
| `CVE-2002-2305` | Demo **ca fail rõ** (CAPEC-7, BLEU 0,0242) | T8 **test** |
| `CVE-2021-41773` | Demo **hạ tầng lab Apache** (workflow, action review, preflight) — **không** phải mẫu đánh giá model | ngoài test |

- 3 CVE được chọn từ 8.303 rows của T8 seed 42 (đã xác minh membership trong `data/external/t8_group_split/split_assignments.jsonl`), mỗi CVE một CAPEC nhóm khác nhau; file `evaluation/datasets/demo_t8_test.json` ghi rule chọn. Artifact PoC/exploit template tĩnh nằm ở `artifacts/test-poc-demo/` (xem `docs/defense/final-demo-script-vi.md` và `docs/poc-demo-package-vi.md`).
- CVE-2021-41773 có sẵn trong retrieval benchmark và lab Apache, nhưng **không nằm trong test set** → chỉ dùng cho phần lab, nói rõ với thầy (badge test không hiển thị cho CVE này).
- CVE khác trong benchmark local (ví dụ CVE-2021-44228): không phải mẫu T8 test; vẫn có workflow reference tĩnh, PoC draft và exploit code reference `NOT_EXECUTED`, không có lab/action review.
- CVE ngoài local: bật `--nvd-lookup` để lấy record NVD thật (`provider=NVD API 2.0`, `record_kind=nvd_live`); lỗi mạng trả 503, không bịa dữ liệu. Nếu NVD không có/không bật và có mô tả người dùng dán → `description_only` (`provider=user_input`, nhãn UNVERIFIED); không có mô tả → 404 rõ ràng; sai định dạng → 422.

## 4. Kịch bản demo từng bước

0. **Demo chất lượng model (test set)** — nhập `CVE-2000-1205` (ca tương đối tốt), `CVE-1999-0022` (ca trung bình) và `CVE-2002-2305` (ca fail). Cả ba hiện badge `T8 test (group-disjoint, seed 42)` + “never used for training”. Giải thích: đây là mẫu lấy từ test split T8 đã xác minh, không phải train.
1. **Vulnerability Input** — mở `/demo/workspace`, mặc định là `CVE-2000-1205` (test sample); bấm “Run local demo”. Để demo lab Apache, nhập `CVE-2021-41773`. Với CVE ngoài local, bật `--nvd-lookup` hoặc dán mô tả.
2. **Vulnerability Analysis** — trang kết quả hiển thị mô tả CVE, nguồn dữ liệu (`source_uri`, provider `local_retrieval_benchmark`), CWE, CAPEC candidate, ExploitDB metadata.
3. **T5 Workflow Generation** — khối workflow hiển thị `workflow_source` và lý do. Trên máy không có checkpoint, nguồn là `DEMO_FALLBACK` (reference workflow), không phải T5.
4. **Workflow Visualization** — từng bước: action, target, parameters, expected result, evidence requirement, safety status. Xem JSON trong `<details>` hoặc tải `workflow JSON`.
4b. **PoC draft** — các probe tĩnh `NOT_EXECUTED` suy ra từ workflow + mô tả; tải `PoC draft JSON`.
4c. **Generated exploit code** — Python reference tĩnh `NOT_EXECUTED`, phân lớp theo CWE/mô tả, chỉ nhắm loopback mặc định; tải `.py` và xem bảng ánh xạ bước workflow → code.
5. **Action Review & Preflight** — chỉ với lab Apache `CVE-2021-41773`: action proposal có typed action, request SHA-256, registry gate, approval state, review readiness và preflight. CVE khác hiển thị “No Action Registry adapter” / “No matching lab preflight”.
6. **Evidence** — bảng artifact + SHA-256 + integrity (đọc lại và đối chiếu manifest), run ID, nguồn evidence, execution status.
7. **Final Result** — tóm tắt hạn chế và nút tải `report JSON` / `report Markdown`.

## 5. Kết quả mong đợi ở mỗi bước

Với CVE-2021-41773 trên GUI không bật checkpoint:

| Bước | Kết quả mong đợi |
|---|---|
| Input | `303` chuyển sang `/demo/workspace/runs/<run_id>` |
| Analysis | CWE-22 (nhãn benchmark), CAPEC-126 là **candidate** xếp hạng qua CWE + mô tả, ExploitDB chỉ là metadata |
| Workflow source | `DEMO_FALLBACK` — “Reference workflow was not generated by T5 for this CVE.” |
| PoC draft / exploit code | Có, `NOT_EXECUTED`; tải được JSON/`.py` tĩnh, không chạy |
| Action gate | `WORKFLOW_INCOMPLETE` (workflow tham chiếu chưa đủ điều kiện approval) |
| Review readiness | `BLOCKED_BOTH` |
| Lab preflight | `LAB_IMAGE_UNVERIFIED` (image lock của 3 image Apache chưa được xác minh digest/platform) |
| Execution status | `EXECUTION_NOT_IMPLEMENTED`, lab `NOT_RUN`, không có verdict khai thác CVE |
| Evidence | 8 artifact, tất cả integrity `MATCH` |
| Export | JSON/Markdown/workflow JSON/PoC JSON/exploit `.py` đều tải được (`200`, `Content-Disposition: attachment`) |

Với CVE khác `CVE-2021-41773` (local benchmark, NVD live hoặc `description_only`): workflow reference 4 bước `DEMO_FALLBACK`, PoC draft và exploit code reference `NOT_EXECUTED` vẫn có; action gate/preflight/review là `None` (không có adapter/lab).

Các trạng thái khác có thể xuất hiện: `BLOCKED_IMAGE_IDENTITY`, `BLOCKED_ACTION_REVIEW`, `BLOCKED_BOTH`, `STATIC_READINESS_COMPLETE`, `EXECUTION_NOT_IMPLEMENTED`.

## 5b. Kết quả theo nhóm (nói gì với thầy)

Nguồn: `reports/e2e_completion/grouped_generation_results.md` (script `scripts/grouped_generation_eval.py`, chạy trên 1.549 test rows).

- **Nhóm hệ thống làm tốt:** CAPEC-76 (n=431) BLEU 0,2516 / ROUGE-L 0,4727 (chỉ 33% weak); flow 4 step (n=1.019) ROUGE-L 0,2973.
- **Nhóm fail:** CAPEC-127, CAPEC-653, CAPEC-111, CAPEC-95, CAPEC-43 (đều ~100% weak, ROUGE-L 0,14–0,19); flow 5 step (ROUGE-L 0,1407); target dài > Q3 (0,1498, 98% weak).
- **Failure mode:** 499 rows bị lặp phase Explore (ROUGE-L 0,1946), 48 rows lặp Experiment (0,1554), 63 rows thiếu hẳn Exploit (0,1466).
- **Liên kết với đặc tính CVE:** CVE ánh xạ vào CAPEC có flow 4 bước, mô tả ngắn/trung bình → hệ thống ổn; CVE thuộc nhóm CAPEC nhiều bước phức tạp hoặc target dài → hệ thống fail, gợi ý thiếu/sai bước.
- **Ca demo đối chiếu:** `CVE-2000-1205` (CAPEC-588, BLEU 0,4995) vs `CVE-1999-0022` (CAPEC-540, BLEU 0,0709) vs `CVE-2002-2305` (CAPEC-7, BLEU 0,0242) — cùng test set T8, khác nhóm, cho thấy rõ "nhóm nào dễ/khó".

## 6. Cách giải thích T5 generation

- T5 là model sinh workflow từ CVE + ngữ cảnh retrieval; workflow của model được kiểm tra schema/action trước khi dùng.
- GUI hiển thị **nguồn workflow** minh bạch: `T5_GENERATED` (model thật sinh), `RETRIEVAL_BASED` (tổng hợp từ retrieval), hoặc `DEMO_FALLBACK` (reference workflow, không phải model).
- Checkpoint được kiểm tra tồn tại (config, tokenizer, weights) trước khi load; không có checkpoint thì GUI hiển thị lý do và dùng fallback có nhãn, **không giả vờ** T5 đã sinh kết quả.
- Trong repository hiện tại, `data/external/t5_stage1_resume6_output` chỉ có manifest/config (không có weights), nên demo mặc định là `DEMO_FALLBACK`. Muốn chứng minh T5 thật phải truyền `--checkpoint` tới thư mục checkpoint đầy đủ.

## 6b. Stage 2 (exploit-technique suggestions)

- Bật bằng `--stage2-checkpoint <dir>` hoặc `$V2A_GUI_STAGE2_CHECKPOINT` (không có thì GUI vẫn chạy, chỉ ẩn phần này).
- Checkpoint Stage 2 không nằm trong repo; lấy từ Kaggle kernel `ttalgies/v2a-t5-stage2-train-only`:
  `kaggle kernels output ttalgies/v2a-t5-stage2-train-only -p <thư-mục>` rồi trỏ tới `<thư-mục>\t5_stage2_outputs\final`.
- Trên trang kết quả của một run demo, bấm **“Chạy Stage 2 mapping suggestions (T5)”**. Kết quả hiển thị badge `STAGE2_MODEL_OUTPUT`, checkpoint SHA-256, technique theo phase Explore/Experiment/Exploit và raw output.
- Nhấn mạnh khi nói: đây là **candidate do model sinh**, không phải mapping CVE→CAPEC/ExploitDB đã xác minh; kết quả được lưu kèm SHA-256 và đọc lại từ đĩa.
- Cần RAM trống ≥ 4 GB (dùng chung preflight với Stage 1). Inference CPU mất khoảng 1–3 phút.
- Kết quả đã kiểm chứng 2026-12-18: checkpoint SHA-256 `2ccfae42a6022e16d5edfd6a65c15ef76a1330f129a635e7fc474764c09de048`, output dạng `Explore: <tên technique>; ... Experiment: ... Exploit: ...`.

## 7. Cách giải thích CWE/CAPEC mapping

- **CWE** là nhãn có sẵn trong snapshot benchmark cục bộ (directly verified mapping) — với CVE-2021-41773 là CWE-22.
- **CAPEC** là *candidate* xếp hạng: ứng viên được lấy qua quan hệ CWE→CAPEC và so khớp mô tả; điểm số chỉ là mức liên quan, **không phải** mapping CVE→CAPEC được xác minh trực tiếp.
- **ExploitDB** hiển thị hai mức: liên kết trực tiếp theo CVE (metadata) và gợi ý semantic theo kỹ thuật. Cả hai chỉ là metadata, không chứng minh exploit hoạt động.
- Trang luôn phân biệt: directly verified / retrieved candidate / semantic suggestion / unavailable.

## 8. Cách giải thích Action Review

- Workflow được adapter chuyển thành **typed action proposal** (action_id, target, step, parameters) và một **request hash SHA-256** để bind run, workflow, step, action, registry version, parameters và target.
- **Action Registry gate** quyết định proposal có được phép tạo approval hay không. Với reference workflow: `WORKFLOW_INCOMPLETE` → chưa đủ điều kiện.
- Khi đủ điều kiện, approval được lưu **persistent** trong Action Review store: lịch sử bất biến, trạng thái `PENDING/APPROVED/REJECTED/EXPIRED/INVALIDATED`, có thời hạn (expiry), tự invalidate khi request thay đổi, và phát hiện sửa đổi trái phép (hash/manifest).
- Nguyên tắc **fail-closed**: thiếu approval, hết hạn, request lệch hash hoặc dữ liệu bị sửa → chặn. GUI không thể vượt gate; approval cũng **không đồng nghĩa** lab đã chạy.

## 9. Cách giải thích evidence

- Mỗi run lưu artifact + `evidence_manifest.json` chứa SHA-256 và kích thước từng file.
- Khi hiển thị/tải, GUI **đọc lại** từng file, tính hash và đối chiếu manifest; lệch hash hoặc thiếu file → trang báo lỗi (`409`), không hiển thị dữ liệu không đáng tin.
- Evidence ở đây là **static analysis + static demo evidence** (`LOCAL_STATIC_DEMO`), run ID và timestamp rõ ràng; execution status `EXECUTION_NOT_IMPLEMENTED`.
- Không có **runtime evidence**: không có quan sát từ container, request/response thật hay exploit output. Evidence này không bao giờ được gọi là “khai thác thành công”.

## 10. Vì sao runtime execution có thể bị block

- Ba image Apache của lab (`vulnerable`, `patched`, `verifier`) chưa có digest, digest type và platform được xác minh độc lập → preflight trả `LAB_IMAGE_UNVERIFIED`.
- Chưa có owner evidence được kiểm chứng cho image identity; owner assertion không được phép tự cập nhật image lock.
- Action Review chưa thể approve workflow tham chiếu (`WORKFLOW_INCOMPLETE`, readiness `BLOCKED_BOTH`).
- Nhánh thực thi lab trong code hiện dừng ở `EXECUTION_NOT_IMPLEMENTED` — đây là trạng thái đúng thiết kế, không phải lỗi demo.

## 11. Những gì dự án đã thực hiện được

- Phân tích CVE cục bộ với provenance rõ ràng (CVE snapshot, CWE, CAPEC candidate, ExploitDB metadata, retrieval evidence).
- Workflow tham chiếu có kiểm tra schema + hiển thị từng bước kèm safety status.
- Action proposal → registry gate → persistent Action Review với hash binding, expiry, invalidation và tamper detection.
- Static lab preflight phản ánh đúng trạng thái image verification (không gọi Docker).
- Evidence được lưu, đọc lại, kiểm tra hash; export JSON/Markdown/workflow.
- GUI một luồng demo xuyên suốt, xử lý lỗi CVE không tồn tại và chặn request không phải local.

## 12. Những gì chưa thể tuyên bố đã hoàn thành

- Chưa chạy lab/container hay khai thác CVE-2021-41773 trong môi trường thật → **không có kết quả reproduction runtime**.
- Chưa xác minh được image identity (digest/platform) cho 3 image Apache.
- T5 generation thật chưa chạy trong demo mặc định (thiếu checkpoint weights cục bộ); workflow đang dùng là reference fallback có nhãn.
- CAPEC/ExploitDB mới ở mức candidate/metadata, chưa xác minh liên kết CVE→CAPEC.
- Chưa có approval hợp lệ nào được cấp cho action thực thi.

---

## Kịch bản thuyết trình demo (~7 phút, tiếng Việt)

**[0:00–0:45] Mở đầu**
“Đây là Vuln2Action-Lab: một pipeline biến CVE thành workflow tái hiện an toàn, có cổng kiểm tra và bằng chứng. Hôm nay tôi demo luồng static end-to-end, mở đầu bằng ba mẫu T8 test split (không dùng để train) và sau đó là CVE-2021-41773 cho phần lab Apache. Nguyên tắc xuyên suốt: mọi thứ không chạy thật đều được dán nhãn rõ ràng.”

**[0:45–1:30] Khởi động GUI**
Chạy `python gui/app.py`, mở `http://127.0.0.1:5000/demo/workspace`. Chỉ localhost; không cần Docker cho phần demo.

**[1:30–2:30] Bước 1–2: nhập CVE và phân tích**
Trang mở sẵn `CVE-2000-1205` (badge T8 test, never used for training); thử thêm `CVE-1999-0022` (ca trung bình) và `CVE-2002-2305` (ca fail cùng test set). Sau đó nhập `CVE-2021-41773` cho lab Apache: mô tả và nguồn CVE, CWE-22 từ benchmark, CAPEC-126 là *candidate* (giải thích vì sao không gọi là mapping xác minh), ExploitDB chỉ là metadata. Thử `CVE-2099-9999`: không có mô tả → lỗi rõ ràng; dán mô tả → run `description_only` gắn nhãn UNVERIFIED, không tạo metadata CVE giả. Có thể bật `--nvd-lookup` để tra CVE ngoài local qua NVD thật.

**[2:30–3:30] Bước 3–4: workflow, PoC và exploit code**
Chỉ badge `DEMO_FALLBACK`: “Máy này chưa có checkpoint T5 đầy đủ nên workflow là reference workflow, không phải T5 sinh. Nếu có `--checkpoint`, nguồn sẽ là T5_GENERATED.” Mở từng bước: action, target, safety status; xem JSON và tải workflow JSON. Mở tiếp mục 4b PoC draft và 4c Generated exploit code: cả hai là văn bản tĩnh `NOT_EXECUTED`, không chạy; với CVE khác `CVE-2021-41773` vẫn có 2 phần này nhưng không có action gate/preflight.

**[3:30–4:45] Bước 5: Action Review và preflight**
Request SHA-256 bind toàn bộ action. Registry gate báo `WORKFLOW_INCOMPLETE` nên chưa được approve; readiness `BLOCKED_BOTH`. Preflight `LAB_IMAGE_UNVERIFIED` vì image chưa được xác minh. Mở trang Action Review persisted để thấy lịch sử/trạng thái được lưu thật, không tính lại trong session. Nhấn mạnh: approval không có nghĩa là lab đã chạy, và GUI không thể vượt gate.

**[4:45–5:45] Bước 6: evidence**
Bảng artifact với SHA-256 và integrity `MATCH`: hệ thống vừa đọc lại file vừa đối chiếu manifest. Đây là static demo evidence, run ID rõ ràng, execution status `EXECUTION_NOT_IMPLEMENTED` — không có runtime evidence. (Có thể minh họa: sửa một file trong run rồi tải lại → bị chặn 409.)

**[5:45–6:30] Bước 7: kết quả và export**
Trang final result tóm tắt CVE, mapping, workflow, review, preflight, evidence, execution status, limitations. Tải report JSON và Markdown.

**[6:30–7:00] Kết luận**
“Dự án đã hoàn thiện luồng static E2E, cổng action review persistent và evidence toàn vẹn. Những gì chưa làm được: chạy lab thật, khai thác CVE thật, xác minh image identity và T5 inference thật trong demo mặc định. Tất cả đều hiển thị đúng trạng thái thay vì bị làm giả.”
