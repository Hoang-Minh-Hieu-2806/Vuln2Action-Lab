# Current architecture audit

Before C.4 Flask `gui/app.py` resolved CVE, unioned edges from processed `capec.json` and `cve_capec_candidates.jsonl`, ranked with full-catalog TF-IDF, and could let a precomputed Word2Vec row override. FastAPI `/analysis/resolve/{cve_id}` called `analyze_cve` ? `resolve_capec` ? `retrieval.capec.default_capec_index`, parsed from XML, then candidate-local TF-IDF. Relationship source, text construction, vectorizer fit scope and tie behavior differed. Direct ExploitDB mapping was a separate exact-code branch.

After migration both adapters call `SharedCapecService`. XML alone supplies relationship edges; processed `capec.json` may enrich display and flow fields only.
