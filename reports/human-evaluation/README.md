# T5 human-evaluation pilot package

Status: **READY FOR REVIEW; no reviewer scores collected**.

This package contains 20 distinct CVEs selected from the T8 group-disjoint fixed-test run. Selection takes one case at the within-CAPEC median sentence-BLEU for each of the 17 CAPEC patterns, then adds one low-, one median-, and one high-sentence-BLEU case from the remaining examples. The metric is used only to construct a range of cases and is not shown in the reviewer dataset. The model and fixed split were not changed.

## Files

- `pilot-dataset.csv`: CVE descriptions, CAPEC-related context, and actual T5 generated flows. It withholds reference flows for first-pass blind review.
- `reviewer-package-hashes.json` records portable SHA-256 values after normalizing text line endings to LF; this avoids false integrity failures across Windows and Unix checkouts. Reviewer score sheets remain blank until real reviewers complete them.
- `pilot-reference-key.csv`: CAPEC-derived reference flows. Reviewers should open this only after first-pass scores are saved.
- `reviewer-score-sheet-template.csv`: blank 20-case sheet; make one copy per reviewer.
- `selection-manifest.json`: selection protocol, split checks, source hashes and status.
- `reviewer-rubric.md`: 1–5 anchors and non-numeric review flags.
- `reviewer-instructions.md`: blind-first review procedure.

## Provenance and limitations

- Prediction source: `data/external/t8_full_eval_output/t5_group_split_test_eval/predictions.jsonl`.
- The JSONL line endings are normalized from Windows CRLF to LF when checking against the stored frozen manifest hash. The normalized content hash is recorded in `selection-manifest.json`.
- All 8,303 prediction CVE IDs were checked against the frozen group assignments and the provided test rows. This pilot selects 20 of those test cases.
- Checkpoint identifier: the Kaggle artifact path recorded in the evaluation manifest. **The weights are not present locally, so model-weight SHA-256 is unavailable.** The prediction artifact hash is not a substitute for a model-weight hash.
- Related CWE values and CAPEC descriptions are derived from the local MITRE CAPEC catalog. A CWE association in this file is not an independently verified CVE→CWE assignment.
- These scores will be a local pilot. They are not the paper's 20-CVE/3-expert consensus and no score has been filled by the project team.
- This package evaluates generated text only. It does not authorize exploit execution or establish that the output works against a vulnerability.

Keep each reviewer's completed sheet separately. If only one reviewer participates, report it as **pilot evaluation — 1 reviewer**; do not call it consensus.

Coordinator note: do not distribute `selection-manifest.json` before first-pass scoring; it includes the sentence-BLEU values used for stratified sampling. Share only the dataset and blank form initially. An incomplete header-only file from an aborted package-generation attempt is preserved under `reports/execution/human-eval-partial-attempt-20261214.csv`; it is not reviewer data.

## Score ingestion

Place one completed `reviewer-score-sheet-template.csv` copy per reviewer in `reports/human-evaluation/completed/`. Keep reviewer sheets separate, fill a score from 1 to 5 or the matching cannot-assess flag for each criterion on all 20 cases, and set the same non-empty reviewer ID on every row in that reviewer's file. Do not copy synthetic test fixtures into this directory.

Validate and summarize actual submissions with:

```powershell
python scripts/ingest_human_scores.py `
  --input-dir reports/human-evaluation/completed `
  --out-json reports/execution/human-evaluation-results-<run-id>.json `
  --out-report reports/execution/human-evaluation-results-<run-id>.md
```

The script refuses to overwrite results. `correctness_percent` is a normalized rating (`mean rating on a 1-to-5 scale divided by 5, then multiplied by 100`), not accuracy or the percent of CVEs judged correct. Agreement is unweighted pairwise Cohen's kappa on numeric correctness ratings. A pilot with fewer than three reviewers is not the paper's Table 6. The current score status is recorded separately as `NOT EVALUATED, N=0 reviewer`.
