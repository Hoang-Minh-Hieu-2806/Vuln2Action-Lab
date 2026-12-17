# Documentation remediation and follow-up

No existing historical report, evaluation JSON, README, registry, source dataset, or model artifact was edited. D.3 adds this correction record and the final claim audit. This respects the repository’s preservation rule while keeping the discrepancy visible.

## Required correction before presenting seed-45 as test

The current evaluation output README and registry overstate provenance relative to the checked-in files. Until owner-approved correction of those existing docs and recovery of source artifacts, quote only:

> “The checked-in seed-45 output reports 1,549 rows and validation split metadata. Its notebook source intends to evaluate the seed-45 test file after copying it to a validation filename, but source split bytes/version and evaluation manifest are missing. Fixed-test membership is unverified.”

Keep the seed `CLOSED` to avoid reusing a potentially consumed holdout. Do not change result JSON or recalculate scores. Recover the exact Kaggle dataset version/manifest, `flow_test.jsonl` hash, saved notebook run/output, and `eval_manifest.json` before a documentation owner revises historical descriptions.

## Demo/defense wording corrections

- Human reviewers: actual N=0, not the paper’s 3 or a planned advisor reviewer.
- FLAN-T5 and SBERT comparative result: not evaluated.
- Model generation: not run/validated in this rehearsal.
- Docker: remote CI #81 passed; local Docker not run.
- Frozen CLI output: `SIMULATED`, rule-based, no exploit proof.
- `47.7/100`: repository implementation coverage, not scientific reproduction.
- Fake sample IDs: fixture-only; not real CVEs.
- Ranking scores: uncalibrated similarities, not probabilities.

Historical docs stay preserved. The owner should approve a targeted additive provenance note beside the evaluation artifact, plus a correction to claims in that artifact’s README and split registry. That correction should state the unverified state and keep the previous claims traceable in Git history; it must not relabel JSON metrics.
