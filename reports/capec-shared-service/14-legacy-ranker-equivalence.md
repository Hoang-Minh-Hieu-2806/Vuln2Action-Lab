# C.4.1 — Legacy ranker equivalence

Ranking policy: **UNDECIDED**. This is compatibility validation, not ranking-quality evaluation.

## Reference and reproducibility

Pre-migration reference is Git `407dc05f692b990e7067f94cdfd6cfe00050ae36`. `c41-freeze-legacy.py` reads that commit with `git show`, loads its scorer implementations, and verifies unchanged text/corpus/ranking dependencies. No checkout or HEAD mutation occurs. The retained `tests/fixtures/capec_c41_legacy.json` contains source SHA-256 values and 21 synthetic input cases across four strategies. These are **not** the 21 independent labels or the circular 120-case benchmark. Regeneration intentionally refuses to overwrite the fixture.

`test_capec_legacy_frozen.py` checks 84 combinations against frozen scores (absolute tolerance 1e-12), candidate sets/counts, tie order, deterministic repeats, positive-only FastAPI order, and finite JSON serialization. Additional closure tests cover blank metadata documents, whitespace normalization, duplicate CWE inputs, absent descriptions, empty pools, and unavailable metadata. No quality metric or threshold was tuned.

## Compatibility contract

Equivalence means the named **scoring strategy on the same canonical corpus, candidate set and query**, with the service's explicit candidate-retention contract. It does not mean byte-for-byte equivalence of every pre-migration API response or equivalence between different method IDs.

| Concern | flask_tfidf_legacy | fastapi_tfidf_legacy | direct_relationship | unified_tfidf |
|---|---|---|---|---|
| Text | stripped name + `. ` + stripped description; query unchanged | whitespace-clean name, repeated name boost 2 plus ID/name/description; query camel-case split | no text scoring | NFKC, camel-case split, collapse whitespace; ID/name/description |
| Corpus / IDF | entire canonical catalog, including empty documents | candidate-local fit, inherited legacy rank_candidates | relation union only | entire canonical catalog |
| Vectorizer | sklearn TF-IDF, 1–2 grams, sublinear TF, project STOPWORDS, single-character token pattern, default lowercase/L2 | same configuration, independent candidate fit | none | same configuration, global fit |
| Similarity | cosine, Python float | cosine, Python float; positive legacy output | neutral 0.0 | cosine, Python float |
| Ties | numeric CAPEC ID | lexical CAPEC ID | numeric CAPEC ID | numeric CAPEC ID |
| Empty query / no overlap | retain candidates at zero | retain candidates at zero; old positive-only rank list was empty | relation order remains | retain candidates at zero |
| Empty pool | MAPPING_UNAVAILABLE, no result | same | same | same |

All methods use a deduplicated union of canonical XML Related_Weakness edges. Duplicate relationships remain counted in provenance. Invalid IDs are rejected at catalog ingestion; malformed query CWE IDs are disclosed in warnings. Scores are similarities, never probabilities. Service output includes every candidate unless explicit top_k/status policy is requested. No cross-method score/order equality is required.

## Verified differences and remediation

The local snapshot has 615 canonical records and 615 processed Flask records, with identical name/description fields and IDs. The old FastAPI parser cleans internal name whitespace for CAPEC-430/431/432; C.4.1 now preserves that behavior when building its index. `c41-corpus-comparison.json` records the raw-record comparison before method-specific normalization.

Two reproduced defects were fixed: dropping blank documents changed Flask's global corpus; and FastAPI index names did not reproduce legacy whitespace normalization. Each had a failing test before its correction. Display overlays now supply execution flows only, preventing Flask-only metadata from changing scores under the same method/source. A negative fixture proves this invariant.

## Deliberate non-equivalence / exclusions

- Old Flask candidates could come from processed catalog relations and CVE-keyed candidate rows. Shared service accepts only canonical XML edges. Those legacy extra edges are not reproduced.
- Old Flask could override its TF-IDF choice with precomputed Word2Vec. That behavior was removed in C.4; this phase does not restore or claim equivalence for it.
- Old FastAPI and C.3 evaluation rank lists filtered zero scores. Shared results retain them for relationship inspection. Positive-score ordering is verified separately; a zero-score candidate is not asserted to be a positive prediction.
- Direct relationship and unified TF-IDF are C.3 evaluation policies, not former Flask/FastAPI API defaults. Direct relation's neutral score and numeric order are an explicit service contract.
- Custom processed catalogs with different ranking text intentionally no longer alter canonical ranking. Frozen fixtures and temporary XML define that boundary. Default local processed text matches the canonical text.
- Alternate optional sklearn fallback, Word2Vec, production model inference, other library versions and arbitrary third-party snapshots are not equivalence claims.
