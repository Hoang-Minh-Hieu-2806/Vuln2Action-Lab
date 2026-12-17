# Prioritized issues

| Priority | Finding | Impact | Evidence / next action |
|---|---|---|---|
| Issue ID | Priority | Feature / location | Description and evidence | Root cause / impact | Recommended fix and verification |
|---|---|---|---|---|---|
| FA-01 | P0 | T5; `generation/t5.py::T5Generator.generate` | Actual local inference was repetitive, one-step, and omitted all phases | Output structure/quality is insufficient to demonstrate paper target | Analyze targets and predictions on fixed split; verify phase coverage and human review before claiming improvement |
| FA-02 | P0 | GUI/demo; `gui/app.py`, `index.html`, frozen artifacts | SIMULATED demo differs from historical toy-lab PASS and from reference flow | Status conflation can invalidate defense claims | Present artifacts separately; verify labels and hashes before demo |
| FA-03 | P0 | Integration; `pipeline/analyze.py`, mapper, connector, GUI | No single request traverses CAPEC→T5→ExploitDB/SBERT with provenance | Paper stage outputs are disconnected; cannot claim end-to-end reproduction | Add a provenance-linked integration run, then verify every stage on one fixed CVE |
| FA-04 | P1 | Data; `connectors/reproduction.py`, processed fixtures | Runtime fixture has 3 CVEs, not paper scale/cutoff | Results cannot support paper-scale claims | Obtain licensed snapshots, hash provenance, rebuild to new run directory, audit split/leakage |
| FA-05 | P1 | SBERT; `mapping/exploit.py::SbertExploitMapper` | Dependency/model absent; tests use fake encoder | Code retrieval stage cannot execute | Install approved package/model locally; record hash; evaluate retrieval against labelled relevance |
| FA-06 | P1 | GUI; `gui/templates/index.html:57` | UI states “local 55k dataset” but current fixture has 3 records | Misleads users about search coverage | Correct label and verify rendered page against current data count |
| FA-07 | P1 | Human study; `docs/human-evaluation` | No expert scores/consensus | Paper Table 6 cannot be compared | Run protocol with 20 authoritative cases × 3 experts; verify completed forms and consensus record |
| FA-08 | P1 | Baseline; evaluation scripts | No comparable FLAN-T5-base experiment verified | Paper Table 5 comparison unsupported | Matched test set, decoding, model provenance and metrics after resource approval |
| FA-09 | P1 | Stage 2 / ExploitDB scripts | No fresh integrated run on complete corpus | Existing code/historical metrics are weaker than current runtime evidence | Run bounded evaluation after source snapshots available; inspect provenance and outputs |
| FA-10 | P1 | Docker evidence; CI run #61 and artifacts | Remote CI and historical PASS are not a fresh local audit run | Evidence can be overgeneralized | Preserve source/commit/environment labels; rerun only with explicit approval |
| FA-11 | P2 | Scoring docs | Existing 47.7/100 and 68.0% use different rubrics | A blended percentage would be misleading | Keep separate denominators and avoid one overall score |
| FA-12 | P2 | Retrieval; `retrieval/semantic.py` | Semantic backend is lexical word/character TF-IDF, not SBERT | Method name may cause incorrect claim | Document backend accurately and separately evaluate SBERT |
| FA-13 | P2 | API; `domain/cve.py` / request schemas | Nonblank IDs are accepted without strict CVE regex; payload-size bounds incomplete | Invalid inputs/resource exhaustion risk | Add validation and size limits; test malformed IDs and oversized descriptions |
| FA-14 | P2 | `docs/paper-reproduction.md` | Stale route and GUI statements | Defense text may conflict with runtime | Reconcile docs and verify all referenced routes/files |
| FA-15 | P3 | GUI template | Literal `?` separators appear where arrows seem intended | Minor readability defect | Fix in a later implementation task and inspect rendered page |
