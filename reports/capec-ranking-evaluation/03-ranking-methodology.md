# 03 — Ranking Methodology

All four methods consume identical CVE query strings, candidate IDs and verified labels from the 21-case dataset. Candidate sets are validated against the local CAPEC XML's CWE relations before scoring. All status-policy comparisons use the same candidates and labels.

| Method | Faithful policy |
|---|---|
| A — Flask TF-IDF | Existing `TfidfCapecSelector`; one global catalog vectorizer, CAPEC name + description, raw query, word TF-IDF (1,2)-grams, sublinear TF, project stopwords and token pattern; positive scores ranked descending then numeric CAPEC ID. No behavior was “improved” for this reproduction. |
| B — FastAPI TF-IDF | Existing `rank_candidates`/`tfidf_cosine_scores`; candidate-only documents, ID + description + boosted name, `split_camel_case` query, same basic vectorizer parameters, zero scores omitted, descending score then lexical CAPEC ID. |
| C — direct relationship baseline | Uses only direct CWE-linked candidate membership; all candidate scores are tied/no relevance score. Numeric CAPEC ID is a deterministic display tie-break, not an inference. |
| D — unified TF-IDF (evaluation-only) | Global catalog vocabulary; NFKC normalization and camel-case splitting on documents and query; CAPEC ID + name + description; common vectorizer parameters; cosine score, positive results, descending score and numeric ID tie-break. Not connected to runtime. |

No method uses CAPEC labels to construct or tune its ranking. One fixed full catalog snapshot is used for global methods; FastAPI retains its actual per-request fit scope. This preserves faithful reproduction, while also making clear that different fit scope/document construction are method differences.

Scores are lexical cosine similarities, not probabilities or calibrated confidence. For TF-IDF methods, zero-scoring candidates are not returned by ranking metrics, matching runtime ranking functions; candidate coverage is reported independently. Direct baseline has tied scores by construction. Metric definitions and denominators are in `results-verified/results.json`.

No random operation or seed is needed. Empty, invalid/unknown CWE, duplicate candidate, duplicate CWE, reverse-order, and repeated-run checks are deterministic diagnostics; invalid or unknown CWEs return no relation candidates in the current index.
