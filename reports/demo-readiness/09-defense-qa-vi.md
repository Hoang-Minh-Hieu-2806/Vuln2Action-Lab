# Defense Q&A — câu trả lời có giới hạn bằng chứng

Mỗi mục gồm câu trả lời ngắn, phần kỹ thuật, căn cứ và tuyên bố không được đưa ra.

## 1. Kiến trúc

1. **Pipeline làm gì?** Ngắn: phân giải CVE, CWE, xếp hạng CAPEC và trình bày metadata/workflow tham chiếu. Kỹ thuật: resolution, mapping và execution/demo là các lớp riêng. Căn cứ: `src/vuln2action/pipeline/analyze.py`, `gui/app.py`, D.3 report 01. Không nói pipeline chứng minh khai thác.
2. **GUI có gọi NVD không?** Ngắn: rehearsal tắt live lookup. Kỹ thuật: `enable_nvd_lookup=False`, dữ liệu từ local snapshot/fixture; health trả `generator=disabled`. Căn cứ: D.3 05, A11. Không gọi snapshot là live verification.
3. **API và GUI trả cùng provenance không?** Ngắn: cùng resolver/domain data, nhưng response/view-model có field riêng. Kỹ thuật: GUI gắn source/status text; API contract có tests. Căn cứ: `api/routes/analysis.py`, `gui/app.py`, `tests/unit/test_cve_resolution_api.py`. Không tuyên bố browser đã kiểm thử mọi API route.

## 2. CVE / CWE / CAPEC

4. **Fake CVE có phải CVE thật?** Không. `CVE-2024-0001..0003` là local fake fixtures, GUI gắn SAMPLE/FAKE. Căn cứ: A07, `data/processed/reproduction/DEMO_FIXTURE.md`. Không trích làm case thật.
5. **CWE đến từ đâu?** Phụ thuộc record; snapshot hiển thị nguồn CWE đã tải cùng dữ liệu, fixture có CWE fixture. Kỹ thuật: provenance ghi source per record. Căn cứ: browser Log4Shell result A02. Không nói được cập nhật live.
6. **CAPEC prediction có phải ground truth cho CVE?** Không. Đây là ranking CAPEC liên kết với CWE, không phải CVE→CAPEC relevance label. Căn cứ: GUI text và C.4.1 reports. Không diễn giải score thành xác suất.
7. **Candidate pool bằng selected results không?** Không nhất thiết; candidate pool và ranking là hai khái niệm. Ranking policy vẫn `UNDECIDED`. Căn cứ: shared CAPEC service docs. Không gọi một scorer là tốt nhất.

## 3. TF-IDF / Word2Vec

8. **Score nghĩa là gì?** Similarity score chưa calibrated, không phải probability/confidence. Căn cứ: UI A02. Không so sánh như xác suất.
9. **TF-IDF đã chứng minh scorer tốt nhất chưa?** Chưa; ranking policy undecided, benchmark labels nhỏ/circular không xác lập quality. Căn cứ: C.3/C.4 reports. Không chọn winner từ benchmark 21 labels.
10. **Word2Vec semantic match là exploit?** Không; đó là semantic candidate dựa trên text/kỹ thuật. Căn cứ: GUI metadata warning. Không nói candidate là PoC chạy được.

## 4. T5 và generation

11. **T5 đã chạy trong D.3?** Không. Factory explicit `enable_generation=False`; health báo disabled. Căn cứ: A11, `/health`, source. Không tuyên bố output model được quan sát.
12. **Checkpoint tồn tại nghĩa là output hợp lệ?** Không; file checkpoint không chứng minh inference, provenance đầy đủ hay chất lượng. Căn cứ: model provenance reports. Không trình generated output cũ là validated.
13. **GUI reference flow là T5 output?** Không. Reference lấy từ CAPEC catalog, UI ghi rõ. Căn cứ: A02/A13. Không gọi reference là generated workflow.

## 5. Evaluation methodology

14. **Seed-45 score là test score?** Không thể xác minh. Metadata ghi validation; notebook định copy test rows sang tên validation; source file/manifest/runtime output thiếu. Căn cứ: D.3 02 và `evidence/seed45-artifact-audit.json`. Không dùng để claim generalization.
15. **Tại sao output 1.549 rows không đủ?** Row count không xác minh danh tính/membership. Cần immutable source split, assignment/hash và eval manifest. Căn cứ: D.3 02. Không suy diễn split từ số dòng.
16. **Human evaluation bao nhiêu người?** N=0 completed reviewer sheets. Kế hoạch reviewer hoặc paper’s 3 experts không phải kết quả. Căn cứ: `reports/execution/evidence-sprint-report.md`, human evaluation status. Không trích paper rating làm kết quả nhóm.
17. **FLAN-T5 / SBERT kết quả?** Chưa đánh giá; FLAN protocol chuẩn bị, SBERT thiếu input/model. Căn cứ: evidence sprint. Không báo metric.

## 6. Leakage / split

18. **Có leakage không?** Một số legacy validation metric có overlap được report lịch sử ghi nhận; group-disjoint mới cần căn cứ split artifacts cụ thể. Seed-45 provenance hiện unverified. Căn cứ: `t5-group-split-plan.md`, D.3 02. Không gộp validation với fixed test.
19. **Có được dùng test để tuning?** Không. Seeds được đóng và không rerun. Căn cứ: split registry. Không mở lại holdout cho tuning.

## 7. ExploitDB / SBERT

20. **Direct ExploitDB match chứng minh exploit an toàn/chạy được?** Không; exact CVE ID trong metadata chỉ evidence metadata. A05 hiển thị cảnh báo. Không tuyên bố version compatibility hay exploitability.
21. **`is_verified_exploit` có true không?** Không được khẳng định; D.3 không chạy exploit và metadata không chứng minh execution. Căn cứ: source contract, D.3 final audit. Không gọi metadata verified.
22. **SBERT có kết quả so sánh?** Chưa; NOT EVALUATED do thiếu nguồn/model. Không nói Word2Vec thắng SBERT.

## 8. GUI/API và accessibility

23. **Browser nào đã chạy?** Chrome điều khiển qua Playwright CLI trên localhost; có screenshots 1440×900, 1280×800, 768×1024, 390×844. Căn cứ: evidence A01–A13. Không tuyên bố đa trình duyệt.
24. **GUI có hỗ trợ bàn phím?** Quan sát Tab đầu tiên tới skip link; form có label và trạng thái polite. Chưa dùng screen reader. Căn cứ: D.3 accessibility review/final report. Không tuyên bố WCAG compliance.

## 9. Docker isolation

25. **Docker lab có chạy trong demo này không?** Không. CI run #81 remote thành công; local Docker không chạy. Căn cứ: GitHub Actions run `50081811873`, workflow. Không nói browser/CLI đã chạy lab.
26. **`SIMULATED` có nghĩa là vulnerability PASS?** Không. Nó là simulated workflow status, frozen verifier chỉ kiểm hash. Căn cứ: CLI JSON, freeze verification. Không gọi nó real lab PASS.

## 10. Security / safety

27. **PoC có hiển thị hoặc chạy?** GUI không render raw snippet; D.3 không click source links, không execute PoC. Căn cứ: test-client URL/snippet tests, template, A02. Không tuyên bố exploit validation.
28. **Source URL có an toàn?** Unit/integration test kiểm absolute HTTP(S) và hostile schemes; browser rehearsal không inject/click hostile URL. Căn cứ: `tests/unit/test_d13_remediation.py`, test run evidence. Không nói browser đã execute/click unsafe URI.

## 11. Paper alignment

29. **47.7/100 là phần trăm paper reproduction?** Không, là implementation coverage rubric của repo. Căn cứ: evidence sprint/alignment matrix. Không nói scientific reproduction đạt 47.7%.
30. **Đã tái lập paper hoàn chỉnh?** Chưa. Human N=0, FLAN/SBERT chưa đánh giá, seed45 provenance unverified và một số thí nghiệm khác chưa comparable. Căn cứ: docs consistency D.3. Không claim full reproduction.

## 12. Hướng phát triển

31. **Bước tiếp theo ưu tiên?** Khôi phục provenance seed45 và sửa tài liệu qua owner-approved additive correction; sau đó chỉ chạy evaluation theo protocol được pre-register. Căn cứ: D.3 02/04. Không mở lại seed đóng để tune.
32. **Khi nào ranking policy được chọn?** Sau bộ relevance labels độc lập, held-out protocol và audit leakage. Căn cứ: C.3/C.4 decision docs. Không chọn dựa vào demo.
