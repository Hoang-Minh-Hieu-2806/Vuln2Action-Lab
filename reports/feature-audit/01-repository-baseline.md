# Repository baseline

## Git state

- Branch: `main`
- HEAD: `c8002da7268767e84d60c833dd3dcfb167d14978`
- Upstream: `origin/main`, ahead 0 / behind 0; `git ls-remote origin refs/heads/main` khớp SHA.
- Working tree trước audit: clean.
- Không pull, merge, commit hoặc push trong phạm vi audit.

## Repository footprint (local)

Local ignored artifacts tồn tại và không nằm trong commit: `data/` khoảng 6.01 GB, `models/` khoảng 244 MB, `artifacts/` khoảng 680 KB, `results/` khoảng 2.6 MB, `dist/` khoảng 154 KB. Đây là quan sát tại workspace; không coi các file ignored là portable hay reproducible từ clone.

Trong `data/processed/reproduction`, fixture hiện tại có 3 CVE, 3 candidate rows; reference mapping rỗng; split có 2 train và 1 validation; `human_eval_20` không phải tập 20 case độc lập. GUI health nhận 615 CAPEC entries từ catalog, nhưng không đồng nghĩa 55k CVE runtime corpus.

Raw local files có CAPEC XML và CWE XML. Không thấy NVD full snapshot directory hay full ExploitDB metadata snapshot ở vị trí dữ liệu repo chuẩn; cache code chỉ có hai tên/record liên quan tới một exploit, tổng khoảng 3 KB. Nguồn ngoài repo và ignored nested data không được xem là artifact tái lập được khi clone.

## Components

| Area | Main paths | Baseline finding |
|---|---|---|
| Core domain/pipeline | `src/vuln2action/domain`, `pipeline` | Workflow/status/evidence model; default generation rule-based |
| Data/connectors | `connectors`, `scripts` | NVD/CWE/CAPEC parsing/build code; no complete paper-scale snapshot |
| Retrieval/mapping | `retrieval`, `mapping` | lexical/TF-IDF, Word2Vec option, SBERT mapper implementation |
| Generation | `generation/t5.py`, `scripts/train_t5.py` | T5 code and local checkpoint(s); runtime result quality is weak |
| Reproduction | `reproduction`, `config/labs` | allowlisted executor, simulation and a real toy cve-001 fixture; other labs are placeholders |
| API/GUI/CLI | `api`, `gui`, CLI package | Independently callable surfaces; no integrated complete chain |
| Evaluation | `evaluation`, `scripts/evaluate*` | retrieval, generation, CAPEC, stage2 evaluation tools and historical artifacts |
| CI | `.github/workflows/ci.yml` | quality matrix and opt-in Docker lab job |

## Documentation consistency

Recent reports are more accurate about simulated/reference-only demo. `docs/paper-reproduction.md` has stale statements about routes/reference-only behavior; GUI label says “local 55k dataset” while the processed reproduction fixture is 3 records. Historical reports contain facts tied to earlier dates/environments; cite the dated artifact and commit when using them.
