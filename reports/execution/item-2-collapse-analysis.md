# Item 2 — T5 output diversity and collapse assessment

## Evidence basis

- Dataset: local `all_flows_slim.jsonl`, 55,420 source rows; exact join to frozen group assignments; 41,381 train, 5,736 validation and 8,303 test rows.
- Output artifact: T8 group-split Stage 1 predictions, 8,303 CVEs. The local CRLF-normalized prediction file matches its stored SHA-256 manifest. Test CVE IDs match the frozen test group exactly.
- Checkpoint: remote T8 Stage 1 checkpoint identifier in evaluation manifest; weights and weight SHA-256 are unavailable locally. This is not the local epoch-5 `checkpoint-3465`.
- Metrics/config: stored metrics report BLEU 0.1640 sentence / 0.2581 corpus, ROUGE-L F1 0.2808, 4 beams, FP32. This is a group-disjoint local experiment, not the paper's Table 5 protocol.

## What the counts show

Training targets have 141 unique normalized flows across 141 CAPEC labels; each CAPEC has one target. The held-out test has 17 CAPEC labels and 17 unique reference targets. The model produces 18 unique predictions, so unique output cardinality is approximately the test target support, despite its 0.2168% unique-output-per-CVE ratio. This ratio alone does not demonstrate collapse when thousands of rows intentionally share one CAPEC target.

Prediction frequencies are still concentrated: the most common generated text appears for 26.32% of test CVEs. Concentration varies by CAPEC; CAPEC-7's top generated text appears in 98.82% of its 2,207 cases, while its target is a single CAPEC-level flow. Thus there is evidence of within-pattern output concentration, but not enough to call all 8,303 outputs one collapsed response.

Generation quality remains limited: 0/8,303 normalized strings exactly equal their references; BLEU/ROUGE are modest; 7,265 outputs (87.50%) contain all three phase markers. The generated text is not semantically validated. Mean repeated-trigram share is 6.65% versus 4.19% in references, a modest increase; all-output repeated-trigram incidence by itself is not diagnostic.

## Root-cause assessment

| Hypothesis | Status | Evidence |
|---|---|---|
| Target construction limits output diversity | **SUPPORTED** | `flow_dataset.py` uses one CAPEC execution-flow target for all CVEs assigned that CAPEC; observed one target per CAPEC in every split |
| Target-frequency concentration contributes | **SUPPORTED, not causal proof** | Largest train target is 13.05%; output frequencies are concentrated in some test CAPEC groups |
| Model produces one output for every CVE | **NOT SUPPORTED** | 18 generated outputs versus 17 test reference targets; output entropy 2.98 bits; per-CAPEC diversity ranges 1–14 |
| Model generalizes semantically to unseen CAPEC flows | **WEAK / NOT ESTABLISHED** | zero exact matches; BLEU/ROUGE are modest; test CAPEC targets are disjoint from train by protocol |
| Decoding alone caused the low diversity | **UNVERIFIED** | Actual local checkpoint sweep not run because only about 2.67 GiB free memory; remote T8 weights are unavailable |
| Architecture/training caused all errors | **UNVERIFIED** | No controlled retraining or ablation was run |

## Conclusion for presentation

Use: “T5 outputs are repetitive at the CVE-row level, but the dataset itself assigns one reference flow per CAPEC. In the fixed test, the model produced 18 distinct outputs for 17 distinct target flows, so the unique-count ratio alone overstates collapse. Predictions are concentrated for some CAPECs and overlap with the reference text is weak; semantic correctness needs human review.”

Do not say decoding fixes collapse, do not claim the model produces valid exploit steps, and do not use the fixed test to select new decoding settings.
