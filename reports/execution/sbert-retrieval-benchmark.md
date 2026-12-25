# SBERT ExploitDB Retrieval Benchmark

## Status: EXECUTED — metadata weak-label benchmark; not paper-equivalent

The local offline benchmark completed on 2026-12-25 using the T8-derived CVE descriptions, local ExploitDB metadata, and local `sentence-transformers/all-MiniLM-L6-v2`. It compares TF-IDF, Word2Vec, and SBERT on the same candidate catalog and frozen CVE-level split. No ExploitDB source code was downloaded or executed.

The full output is `results/retrieval/sbert-minilm-l6-v2-t8weak-20261225/benchmark.json` (7,463,667 bytes, SHA-256 `68b332d37daedbd7b4e4df94776d2b70ca2949d63bf04aca0ab9f51e3a51dece`). `results/` is gitignored; this report records the summary and provenance, but the prediction-level JSON remains a local artifact and must be retained separately for full auditability.

## Dataset, split, and environment

- CVE descriptions: 55,420 unique; ExploitDB metadata descriptions: 46,710.
- Weak-labeled CVEs: 6,740 (1,348 development, 5,392 test); no labeled CVEs were excluded for missing descriptions.
- Split: deterministic CVE-level random split, seed 42, 20% dev / 80% test. Split manifest SHA-256: `89664a86e2276e69cad01146cb3be102e8017e2e3a0da7252735b7c0ebb36720`.
- `cves.jsonl` SHA-256: `78cadef5045b80c5399dea824d07a2de7b8b71b0568e6bb9dc8d27325fe0af79`.
- `exploitdb.jsonl` SHA-256: `a1de7faf97b3b172985acb084efc124db8661d5fc2542b304bc102768cf16e5a`.
- SBERT model tree SHA-256: `4ebd3aa716f36b6adf4c9a652e1d50b2eaa08d29b293e2a82bb709692cd3632b`.
- Python 3.13.2, NumPy 2.5.3, scikit-learn 1.9.1, gensim 4.4.0, sentence-transformers 5.7.0.
- Benchmark script SHA-256: `3be1c53aecb237735729099e564fdccbc0298612467995afb1a87265f6775730`; mapper SHA-256: `0eaff339e12ac82f609fbfa8945f4987ff616fe687e02ef4fabb53066760e91f`.

## Retrieval metrics

Recall@K is per-query recall over all ExploitDB records linked to that CVE by metadata; MRR uses the first relevant record's rank. Values below are test results, except the development values explicitly labeled dev.

| Method | Split (queries) | Recall@1 | Recall@5 | Recall@10 | MRR |
|---|---:|---:|---:|---:|---:|
| TF-IDF | Dev (1,348) | 0.6476 | 0.8477 | 0.8907 | 0.7659 |
| TF-IDF | Test (5,392) | **0.6188** | **0.8282** | **0.8736** | **0.7407** |
| Word2Vec | Dev (1,348) | 0.0714 | 0.1295 | 0.1631 | 0.1042 |
| Word2Vec | Test (5,392) | 0.0650 | 0.1318 | 0.1666 | 0.1021 |
| SBERT MiniLM-L6-v2 | Dev (1,348) | 0.6029 | 0.7661 | 0.8124 | 0.7066 |
| SBERT MiniLM-L6-v2 | Test (5,392) | 0.5780 | 0.7580 | 0.8044 | 0.6886 |

TF-IDF outperformed SBERT on all reported test ranking metrics; Word2Vec performed substantially worse. Therefore this benchmark does **not** support a claim that SBERT is the best retriever for this dataset/protocol.

## Threshold metrics (selected on dev only)

The threshold is selected by top-1 relevance F1 on the development split, then applied unchanged to test. These binary metrics are separate from the ranking metrics above.

| Method | Dev threshold | Dev F1 | Test precision | Test recall | Test F1 | Test TN / FP / FN / TP |
|---|---:|---:|---:|---:|---:|---|
| TF-IDF | 0.2657 | 0.8341 | 0.7303 | 0.9235 | 0.8156 | 606 / 1,217 / 273 / 3,296 |
| Word2Vec | 0.9713 | 0.2618 | 0.3220 | 0.2417 | 0.2762 | 4,799 / 200 / 298 / 95 |
| SBERT | 0.5895 | 0.8034 | 0.6614 | 0.9526 | 0.7807 | 405 / 1,635 / 159 / 3,193 |

SBERT's selected threshold favors high recall at the cost of many false positives. TF-IDF's test F1 is higher under this dev-selected protocol. Threshold comparisons are sensitive to the candidate pool and weak labels.

## Limitations and interpretation

- ExploitDB CVE codes are weak relevance labels, not independent human judgments. Missing CVE associations are treated as non-relevant, even if an exploit is actually related.
- A CVE may have multiple associated ExploitDB records; Recall@K accounts for all known links, while MRR uses the first known relevant rank.
- Metadata descriptions can repeat CVE/product identifiers, which can make lexical retrieval look better. These are not external semantic relevance labels.
- The random split is CVE-level, not a temporal or product-disjoint split. Results characterize this local catalog and should not be generalized as exploitability, PoC success, or paper reproduction.
- This is an evaluation of metadata description retrieval only. It does not fetch, inspect, or run exploit source code.

## Verification

- `python -m pytest tests/unit/test_sbert_retrieval_benchmark.py tests/unit/test_sbert_exploit_mapper.py -q -p no:cacheprovider --basetemp=<isolated-temp>`: 17 passed.
- `python -m ruff check scripts/benchmark_sbert_retrieval.py tests/unit/test_sbert_retrieval_benchmark.py`: passed.
- `python -m ruff format --check scripts/benchmark_sbert_retrieval.py tests/unit/test_sbert_retrieval_benchmark.py`: passed.
- The benchmark ran entirely with local inputs and a local model. The harness does not download files or access the network.
