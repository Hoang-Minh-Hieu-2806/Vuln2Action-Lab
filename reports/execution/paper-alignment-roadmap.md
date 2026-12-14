# Paper-alignment roadmap (for Wednesday report)

Scope: prioritize truthful, reviewable work against the supplied Vuln2Action PDF. The matrix score is implementation coverage, not scientific reproduction.

## P0 — finish before presenting

1. **Use the actual checkout state in the demo.** Current data directory is a 3-CVE fixture; do not claim the full 114,560-CVE snapshot is present. Choose one fixture CVE and rehearse the Flask reference-only demo. If using T5, label it epoch-5 generated text and explicitly unvalidated.
2. **Explain the three distinct outputs.** CAPEC execution-flow reference, T5 generated flow, and Docker `cve-001` toy lab PASS are separate evidence. Do not imply the toy lab validates the generated flow or a real vulnerability.
3. **Show paper metrics and local metrics side by side with protocol caveat.** Paper T5 BLEU .7589 (Table 5); local group-test corpus BLEU .2581 and ROUGE-L F1 .2808 (8,303 rows, 18 distinct generated texts; T8 report). Historical leaked validation .4802 is not generalization evidence.
4. **CAPEC evaluation caveat.** Circular CVE2CAPEC-derived benchmark 87/100 (Word2Vec) and 86/100 (TF-IDF) vs independent set 21 cases: Word2Vec .1905, TF-IDF .3333, coverage 12/21. Do not conflate similarity with accuracy.
5. **PoC provenance and safety.** One live EDB-46000 fetch is verified with hash/source; retrieval is optional and read-only. The API leakage of unrelated snippets was fixed in this branch's working diff; regression test added.
6. **Verification completed in this checkout.** Full pytest: 370 passed, 6 skipped; Ruff check/format and `git diff --check` passed; compileall passed earlier in this task. CLI sample listing, Flask/API test-client smoke, and frozen demo verifier passed. Docker and actual model inference were not run.
7. **Paper deviation and model protocol updated.** Stage 1 input is CVE description only, matching the audited training data. CAPEC reference context is displayed separately and is not asserted as model input. The paper is internally mixed: p.2/p.12 describe procedural, non-executable abstractions; §2.4 p.7 retrieves code. Retrieved PoC text is never executed.

## P1 — research quality after report

- Implement a paper-aligned missing-CWE CAPEC inference path with a new, unfrozen evaluation protocol; don't edit frozen split manifests.
- Expand the independent CAPEC review set and have independent reviewers judge labels; never tune on fixed test.
- Evaluate full SBERT retrieval with relevant/non-relevant labels, threshold protocol, candidate recall, precision/recall/MRR, and retrieval coverage.
- Run comparable FLAN-T5 BASE only when compute/checkpoint is available; preserve new run ID and full config.
- Prepare anonymous human-review package for 20 CVEs and three actual cybersecurity reviewers; current forms are blank and scores are unavailable.
- Extend checkpoint provenance to tokenizer/config and full-directory manifests; current hash covers model weights only. Keep CVE-only Stage 1 conditioning and log other retrieved contexts separately unless a matching checkpoint is trained.
- Run a development-only decoding comparison when a safe memory budget/checkpoint is available; current sweep is NOT RUN. Investigate per-CAPEC output concentration without tuning the consumed fixed test.

## P2 — future work

- Rebuild the full 114,560-CVE snapshot from versioned raw inputs and store manifests/hashes; current checkout lacks it.
- Reproduce A100 resource protocol; current local CPU measurements are not comparable.
- Extend isolated lab fixtures only with explicit safe manifests and vulnerable/patched checks; no external targets.
- Reconcile the paper's stated executable-code contribution with its limitations about textual abstractions and lack of execution validation.

## Resource gates

No new training, large model download, external dataset upload, batch PoC fetch, or Docker startup was initiated. Those require a separate resource plan; deadline work should use already-recorded artifacts and small local tests.
