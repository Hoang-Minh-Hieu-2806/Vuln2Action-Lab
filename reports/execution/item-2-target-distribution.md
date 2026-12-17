# Item 2 — Stage 1 target distribution audit

Audit date: 2026-12-14. This is a read-only analysis of the local T8 dataset and frozen group split. It does not retrain or modify the data, manifest, or evaluation outputs.

## Inputs and integrity

The actual Stage 1 group-split training source is `data/external/t8_dataset/all_flows_slim.jsonl` (55,420 rows; SHA-256 `c8f0ac889b97290e8bb53a914e85af444e18708a3de34645545b4b6b4b451bfb`). The frozen split assignments contain 55,420 CVEs (SHA-256 `ec317eb0dd7b4f6fed842d26b9566732df5fb796671eb4eac592187b8f97dc6b`). The audit joined every source CVE to exactly one assignment, found 0 unmatched IDs and 0 target mismatches. CVE descriptions were matched from the local train/validation JSONL files for all 55,420 rows.

Statistics and top targets are reproducible with `scripts/analyze_t5_collapse.py`. Raw JSON/CSV outputs are in `reports/execution/item-2-analysis-20261214-r2/`. Split assignment and source files were only read.

## Target and input distribution

| Metric | Train | Validation | Fixed test |
|---|---:|---:|---:|
| Samples | 41,381 | 5,736 | 8,303 |
| Unique normalized targets | 141 | 18 | 17 |
| Unique CVE descriptions | 40,320 | 5,582 | 7,972 |
| Most frequent target count | 5,400 | 1,395 | 2,912 |
| Most frequent target ratio | 13.05% | 24.32% | 35.07% |
| Target entropy (bits) | 4.9805 | 2.9936 | 2.2386 |
| CAPEC labels | 141 | 18 | 17 |
| Mean unique targets per CAPEC | 1.0 | 1.0 | 1.0 |
| CAPEC labels with exactly one target | 141/141 | 18/18 | 17/17 |

The train subset has 1,061 duplicate input-description rows. In 37 cases, a normalized input text maps to multiple target/CAPEC labels; this small ambiguity is present, but most rows have distinct input text. Across the whole 55,420-row source, each CAPEC label is associated with exactly one normalized execution-flow target, and no normalized target is associated with multiple CAPEC labels.

This relationship follows the builder: a CVE is paired with a selected CAPEC and the target is that CAPEC's reference execution flow. Therefore the learning target is a CAPEC-level template repeated across many CVEs, rather than a unique workflow per CVE. The grouped split deliberately keeps each target group in one split, leaving 17 target classes in test and none overlapping train. This makes the test a zero-shot CAPEC-flow split and limits the maximum relevant output diversity to the number of target classes.

The most frequent train target appears 5,400 times (13.05%). This supports label frequency concentration, but it does not establish that imbalance alone caused any model behavior.

## Generated outputs

The T8 test predictions contain 8,303 unique CVE IDs and match the frozen test ID set exactly. There are 18 distinct predictions for 17 distinct reference targets. See `diversity.json`, `target_top10.json`, `prediction_top10.json`, `prediction_capec_diversity.json`, and `capec_target_diversity.csv` in the run directory.

The evaluation manifest's prediction hash is SHA-256 `154237781f911ea67c8a1bf5e535f57d89b0aac5da9c3e9b3fe14a14542d88c7`. The local Windows copy has CRLF line endings; normalizing CRLF to LF reproduces that manifest hash exactly. Raw local bytes have a different hash due to line endings.

| Output metric | Observed value |
|---|---:|
| Rows / unique CVE IDs | 8,303 / 8,303 |
| Unique normalized predictions | 18 |
| Unique prediction ratio per CVE | 0.2168% |
| Unique predictions / unique test references | 18 / 17 = 1.0588 |
| Most frequent prediction | 2,185 rows (26.32%) |
| Most frequent reference target | 2,912 rows (35.07%) |
| Empty or unstructured predictions | 0 |
| All three phase labels present | 7,265 (87.50%) |
| Mean output length | 270.2 alphanumeric tokens |
| Exact normalized prediction/reference matches | 0 |

All predictions contain at least one repeated trigram, but references do too. Using the repository's `repetition_rate(text, n=3)`, mean repeated-trigram share is 6.65% in predictions versus 4.19% in references. Treat this as a rough repetition indicator, not a semantic validity measure. Within-CAPEC diversity varies: CAPEC-7 has 8 outputs among 2,207 CVEs but one output accounts for 98.82%; CAPEC-540 has 14 outputs among 2,912 CVEs with its top output at 57.97%.

Stored T8 metrics remain sentence BLEU 0.1640, corpus BLEU 0.2581, and ROUGE-L F1 0.2808. They are below paper Table 5's T5 BLEU 0.7589, but the data, split, training and protocol differ; this is not a direct paper comparison.

## Stage 2 output note

Local Stage 2 predictions contain 10,117 rows, 32 unique normalized outputs, 13 unique normalized references, and 0 exact normalized prediction/reference matches. Their normalized-LF SHA-256 matches the recorded manifest (`2ada2f351e290a591c0faa7ac3b5d2457ea2f36120497833e0e2b40e344a3a45`). The local checkout does not contain the Stage 2 split assignment manifest, so test membership cannot be independently re-verified here; the existing report calls this a fixed-test result. This is a different target (`target_exploit_techniques`) and is not comparable to Stage 1.

## Interpretation

The historical phrase “severe mode collapse” based only on 18/8,303 unique outputs is too strong: the fixed test itself has only 17 distinct reference flows, because each CAPEC label has one target. Output cardinality is close to reference support (18 versus 17). There is still evidence of concentrated predictions for some CAPEC groups, no exact text matches, low BLEU/ROUGE, and 12.5% missing at least one phase marker. These indicate model/label generalization and fidelity problems, but the available aggregate evidence does not isolate their cause. Do not claim the decoding settings or one training factor is the sole cause.
