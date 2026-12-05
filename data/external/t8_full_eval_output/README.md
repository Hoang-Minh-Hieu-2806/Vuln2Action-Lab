# T8 group-split — full evaluation output

Source: Kaggle kernel `ttalgies/v2a-t5-group-split-eval-only` version 3 (`COMPLETE`).
Downloaded in full from the kernel output; the duplicated `Vuln2Action-Lab/` repo clone that
Kaggle creates inside every kernel output is intentionally excluded here (it duplicates tracked
source files). All research artifacts are kept.

## Files

| Path | Bytes | Role |
|---|---:|---|
| `group_split_test_eval_data/flow_validation.jsonl` | 51.279.277 | Frozen **test** split rows (named `validation` because `evaluate_t5.py` only accepts that split name) |
| `t5_group_split_outputs/eval_manifest.json` | 531 | Hashes of the final eval artifacts |
| `t5_group_split_outputs/group_split_test_metrics.json` | 805 | Copied fixed-test metrics |
| `t5_group_split_test_eval/eval_status.json` | 270 | `status = COMPLETE`, rows written |
| `t5_group_split_test_eval/metrics.json` | 805 | Original fixed-test metrics |
| `t5_group_split_test_eval/predictions.jsonl` | 32.072.231 | 8.303 generated flows |

## Verification

- 8.303 prediction rows, 8.303 unique CVE ids; all 8.303 belong to the **test** group, 0 train, 0 validation.
- Test evaluated exactly once; no tuning was performed on it afterwards.
- `group_split_test_metrics.json` SHA-256: `f896bf61d97b3ca74fc29ec16cc0d04aca2581a257bde9768b17d8e7c4805d99`
- `predictions.jsonl` SHA-256: `154237781f911ea67c8a1bf5e535f57d89b0aac5da9c3e9b3fe14a14542d88c7`
- `eval_status.json` SHA-256: `9ac9840c0bc06ab0e216867ecda1c5970d078d8543be40714b7cabf75006d0d1`

## Metrics (fixed test, 8.303 rows)

BLEU **0,1640**; BLEU corpus 0,2581; ROUGE-1 F1 0,4036; ROUGE-2 F1 0,1923; ROUGE-L F1 **0,2808**.
Structural check: 7.265/8.303 rows have all three phases, but only **18 unique predictions** —
severe mode collapse. Not paper-comparable (5/50 epochs, ~176 CAPEC with flow, 2×T4, FP32).

Full interpretation: `reports/execution/t8-group-split-retrain-report.md` section 5.
