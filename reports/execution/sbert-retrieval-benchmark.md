# SBERT ExploitDB Retrieval Benchmark

## Status: BLOCKED — full local inputs unavailable

The retrieval benchmark is implemented, but no benchmark metrics are reported because this checkout does not contain the required ExploitDB metadata or a local SBERT model. The only CVE file in `data/processed/reproduction/` is the three-row demo fixture (`CVE-2024-0001` through `CVE-2024-0003`); the benchmark refuses fewer than 1,000 labeled CVEs by default. The fixture is not experimental evidence.

Inventory checked on 2026-12-15:

| Input | Observed state |
|---|---|
| `data/raw/exploitdb/files_exploits.csv` | Missing |
| `data/processed/reproduction/exploitdb.jsonl` | Missing |
| `data/processed/reproduction/cves.jsonl` | 3 demo rows; 1,004 bytes; SHA-256 `c785f296f09674b41f83c5c80945223da2bd8e9594f9203c6e1e083c79aab572` |
| local `sentence-transformers` package/model | Package unavailable; no local model was supplied |

Therefore no TF-IDF, Word2Vec, or SBERT benchmark was run, no split manifest was generated, and no JSON metrics artifact exists. The benchmark is **NOT EVALUATED**; there are no precision, recall, MRR, or selected-threshold values to report.

## Implemented protocol

`scripts/benchmark_sbert_retrieval.py` uses ExploitDB `cve_ids` as weak relevance labels and CVE descriptions as queries. It freezes a CVE-level split (seed 42, 20% development / 80% test) and records ordered SHA-256 hashes for both ID lists and source files. Threshold selection uses only development top-1 relevance and cosine scores. Test metrics are computed after threshold selection. Recall@K is the per-query fraction of all known relevant exploit records retrieved in the first K results; MRR uses the rank of the first relevant result. The threshold metrics describe whether the top-ranked exploit is relevant and are reported separately from ranking metrics.

Comparators use the same query split and candidate descriptions: TF-IDF word unigrams/bigrams, Word2Vec, and SBERT. Inputs and the model must already exist locally; this script does not download files, access the network, or execute exploit code. The SBERT mapper batches query ranking and uses deterministic score-descending/index-ascending tie breaking.

These labels are weak: ExploitDB CVE associations are not independent human judgments, one CVE may have multiple associated exploits, and metadata descriptions may repeat product or CVE names. The benchmark would measure retrieval against this metadata catalog, not exploitability or reproduction success.

## Verification

- `python -m pytest -q tests/unit/test_sbert_exploit_mapper.py tests/unit/test_sbert_retrieval_benchmark.py`: 15 passed. These are unit tests using synthetic inputs, not benchmark results.
- `python -m ruff check src/vuln2action/mapping/exploit.py scripts/benchmark_sbert_retrieval.py tests/unit/test_sbert_exploit_mapper.py tests/unit/test_sbert_retrieval_benchmark.py`: passed.
- `python -m ruff format --check ...` on the same files: passed.

## Unblocking

Provide the complete local `cves.jsonl` and `exploitdb.jsonl` inputs plus an already-downloaded SentenceTransformer model directory. Then run:

```powershell
python scripts/benchmark_sbert_retrieval.py `
  --dataset-dir data/processed/reproduction `
  --sbert-model-path <local-model-directory> `
  --out results/retrieval/sbert-exploitdb-<new-run-id>
```

The output directory must be new. Review the generated JSON against its recorded source and split hashes before adding any measured values to this report.
