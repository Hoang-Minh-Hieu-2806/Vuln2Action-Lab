# 08 — Explainability and Output Contract

No runtime contract changed in C.3. For Phase C.4, return candidate provenance and ranking explanation separately:

```json
{
  "capec_id": "CAPEC-136",
  "capec_name": "...",
  "relationship_type": "direct_cwe_capec",
  "relationship_source": "MITRE CAPEC Related_Weakness; CAPEC 3.9 snapshot",
  "is_direct_relationship": true,
  "ranking_method": "tfidf_cosine_global_v1",
  "ranking_score": 0.42,
  "capec_status": "Draft",
  "rank": 1,
  "explanation": "Candidate linked to input CWE; lexical cosine ranked it first among eligible candidates."
}
```

Scores are illustrative only. Similarity is not probability or calibrated confidence. `relationship_type` must distinguish direct source relation from expanded/derived edge, text similarity, metadata heuristic, or fallback. Ranking relevance cannot upgrade relationship provenance. If no relation exists, return an explicit unavailable state rather than a fabricated CAPEC.

Recommended future deterministic order: (1) declared eligibility/status policy; (2) primary score for the named method; (3) direct relationship evidence class only when candidate pools mix classes; (4) declared status priority, if any; (5) normalized numeric CAPEC ID. Do not combine relation evidence and text score into an unexplained weighted score.

For reproducibility, include method/version, CAPEC and CWE source release/hash, text construction, fit scope, preprocessing, and tie-break. Omit score for the relation-only baseline rather than serializing zero as if it were a relevance score.
