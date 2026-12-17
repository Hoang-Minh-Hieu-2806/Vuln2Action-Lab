# Ranking strategies

- `flask_tfidf_legacy`: existing Flask full-catalog TF-IDF/name+description behavior and numeric-ID tie ordering.
- `fastapi_tfidf_legacy`: existing candidate-pool TF-IDF behavior and lexical-ID ties.
- `direct_relationship`: score counts supplied CWE edges covered; numeric CAPEC tie break. This is relationship prioritization, not CVE ground truth.
- `unified_tfidf`: fixed full catalog, `capec_selection_text`, same vectorizer/scoring across adapters, numeric-ID ties.

All outputs share one schema; nonfinite score is zero. Zero-score lexical results remain visible as candidates but do not become old-style selected predictions. Similarity is not probability. No tuning or canonical winner claim.
