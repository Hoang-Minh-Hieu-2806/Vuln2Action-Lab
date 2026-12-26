# Paper-alignment roadmap (for Wednesday report)

Scope: prioritize truthful, reviewable work against the supplied Vuln2Action PDF. The matrix score is implementation coverage, not scientific reproduction.

## P0 — finish before presenting

1. **Use the actual checkout state in the demo.** Current data directory is a 3-CVE fixture; do not claim the full 114,560-CVE snapshot is present. Choose one fixture CVE and rehearse the Flask reference-only demo. If using T5, label it epoch-5 generated text and explicitly unvalidated.
2. **Explain the three distinct outputs.** CAPEC execution-flow reference, T5 generated flow, and Docker `cve-001` toy lab PASS are separate evidence. Do not imply the toy lab validates the generated flow or a real vulnerability.
3. **Show paper metrics and local metrics side by side with protocol caveat.** Paper T5 BLEU .7589 (Table 5); local group-test sentence BLEU .1640 (corpus BLEU .2581) and ROUGE-L F1 .2808 from `evaluate_t5.py` scorers (8,303 rows, 18 distinct generated texts; T8 report). Rescoring with the shared `metrics.py` scorer gives sentence BLEU .1650 / corpus BLEU .2601 / ROUGE-L F1 .2773; use only that set when comparing with FLAN-T5. Historical leaked validation .4802 is not generalization evidence.
4. **CAPEC evaluation caveat.** Circular CVE2CAPEC-derived benchmark 87/100 (Word2Vec) and 86/100 (TF-IDF) vs independent set 21 cases: Word2Vec .1905, TF-IDF .3333, coverage 12/21. Do not conflate similarity with accuracy.
5. **PoC provenance and safety.** One live EDB-46000 fetch is verified with hash/source; retrieval is optional and read-only. The unrelated-snippet API leak was fixed and committed before this evidence sprint.
6. **Pre-sprint verification snapshot.** The prior audit recorded 370 passed, 6 skipped; that is a historical count, not the final evidence-sprint suite. Current verification and final counts are in `reports/execution/evidence-sprint-report.md`. Docker and actual model inference were not run in that sprint.
7. **Paper deviation and model protocol updated.** Stage 1 input is CVE description only, matching the audited training data. CAPEC reference context is displayed separately and is not asserted as model input. The paper is internally mixed: p.2/p.12 describe procedural, non-executable abstractions; §2.4 p.7 retrieves code. Retrieved PoC text is never executed.

## P1 — research quality after report

- Missing-CWE CAPEC inference is implemented as default-off TF-IDF candidates with provenance and tests. Full-data counts and candidate quality remain NOT EVALUATED; do not edit frozen split manifests.
- Expand the independent CAPEC review set and have independent reviewers judge labels; never tune on fixed test.
- A fixed-split SBERT retrieval benchmark has been executed locally with offline inputs and a local MiniLM model: test 5,392 weak-labeled CVEs; TF-IDF MRR .7407 > SBERT .6886 > Word2Vec .1021. It is metadata-only with weak CVE-code labels, not a code/PoC retrieval result and SBERT does not beat TF-IDF. Details: `reports/execution/sbert-retrieval-benchmark.md`.
- FLAN-T5-base training is COMPLETE on Kaggle on the frozen T8 split (5 epochs, global step 3235, repo commit `d33d4cb…`, single planned run, no test tuning); the private training-output dataset is ready and the eval kernel `ttalgies/v2a-flan-t5-base-group-split-eval-only` is QUEUED. Evaluation and the shared-scorer comparison with T5 are pending, and no FLAN result is claimed yet. Preserve the run manifest and full config.
- Human-review package and score-ingestion parser are ready for 20 CVEs; forms are blank and there are zero real reviewers/scores. Obtain three actual cybersecurity reviewers without filling any scores on their behalf.
- Extend checkpoint provenance to tokenizer/config and full-directory manifests; current hash covers model weights only. Keep CVE-only Stage 1 conditioning and log other retrieved contexts separately unless a matching checkpoint is trained.
- Run a development-only decoding comparison when a safe memory budget/checkpoint is available; current sweep is NOT RUN. Investigate per-CAPEC output concentration without tuning the consumed fixed test.

## P2 — future work

- Rebuild the full 114,560-CVE snapshot from versioned raw inputs and store manifests/hashes; current checkout lacks it.
- Reproduce A100 resource protocol; current local CPU measurements are not comparable.
- Extend isolated lab fixtures only with explicit safe manifests and vulnerable/patched checks; no external targets.
- Reconcile the paper's stated executable-code contribution with its limitations about textual abstractions and lack of execution validation.

## Resource gates

No new training, large model download, external dataset upload, batch PoC fetch, or Docker startup was initiated. Those require a separate resource plan; deadline work should use already-recorded artifacts and small local tests.
