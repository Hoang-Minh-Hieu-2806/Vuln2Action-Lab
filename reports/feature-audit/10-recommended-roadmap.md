# Roadmap

## Before defense / immediate

1. Keep demo on frozen SIMULATED/rule-based path; run verifier immediately before presenting.
2. Show CAPEC score as similarity/ranking, not accuracy; explain fixture has 3 CVEs.
3. If displaying T5, disclose actual local output quality and checkpoint identity. Do not call it successful workflow or exploit.
4. Separate historical cve-001 lab PASS from demo freeze and remote CI evidence.
5. State that SBERT, full paper dataset, three-expert human study and comparable FLAN/A100 experiments are unavailable.
6. Use paper alignment report and limitations for questions; do not cite one blended completion percentage.

## P1 research/engineering

1. Obtain legally usable, paper-window source snapshots and write immutable provenance manifests; rebuild only in a new run directory.
2. Freeze group-disjoint data splits and leakage audit before model evaluation.
3. Diagnose T5 target/prediction distribution, phase coverage and repetition; do not tune on fixed test data.
4. Integrate stage outputs with typed provenance and explicit unavailable statuses; no fabricated fallback output.
5. Make SBERT/model availability explicit; evaluate retrieval with labelled relevance and recall/MRR/precision, plus code-path integrity.
6. Reconcile GUI text and paper reproduction documentation.
7. Prepare the 20-CVE × 3-expert evaluation package; collect real scores only.

## P2 paper-aligned experiments

- Independent CAPEC top-1/candidate recall with two reviewers and adjudication.
- Matched T5 vs FLAN-T5 baseline and stage-2 evaluation.
- SBERT exploit-code retrieval evaluation with source/path/hash.
- Resource measurements on stated hardware with reproducible protocol.
- Docker vulnerable/patched comparison only for allowed lab fixtures, with teardown and stored evidence.

## Definition of a defensible “reproduced” claim

Record dataset/split/model hashes, exact protocol, environment, generated outputs, evaluation scripts and metrics. For human evaluation, preserve anonymized reviewer scores and consensus procedure. Compare paper metrics only when data, model, decoding, labels and hardware protocol are sufficiently aligned; otherwise report them as non-comparable.
