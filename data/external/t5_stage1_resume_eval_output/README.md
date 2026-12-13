# Stage 1 resume — fixed-test evaluation (seed 44)

Source: Kaggle kernel `phamquang0606/v2a-t5-stage1-resume-eval-only` version 1 (`COMPLETE`).
The kernel's duplicated repo clone and the test-row file are excluded; test rows are
reproducible from `ttalgies/v2a-stage1-seed44-split` / the frozen seed-44 manifest.

## Files

| Path | Bytes | Role |
|---|---:|---|
| `t5_stage1_resume_outputs/group_split_test_metrics.json` | 818 | Copied fixed-test metrics |
| `t5_stage1_resume_outputs/eval_manifest.json` | — | Hashes of final artifacts |
| `t5_stage1_resume_test_eval/eval_status.json` | 280 | `status = COMPLETE`, rows written |
| `t5_stage1_resume_test_eval/metrics.json` | 818 | Original fixed-test metrics |
| `t5_stage1_resume_test_eval/predictions.jsonl` | 20.266.317 | 5.352 generated flows |
| `t5_stage1_resume_test_eval/eval_manifest.json` | — | Hashes of metrics/predictions/status |

## Verification

- 5.352 prediction rows, 5.352 unique CVE ids; all 5.352 belong to the **test** group of seed 44,
  0 train, 0 validation. Evaluated exactly once; no tuning afterwards.
- `metrics.json` SHA-256: `0b08dea9173f09a453bea40ea9ad0889ce8e8d0e37a48ced986f47157b508304`
- `predictions.jsonl` SHA-256: `d8dc88fd3f2362402b876bd0a3f5bd05370e8b70d239bc4cbff49335edfae8cb`
- `eval_status.json` SHA-256: `4e2b53d7774ad0fbf14101cae8c31c54d4c1dee9a4b00170e055549395191945`

## Metrics (fixed test, 5.352 rows)

BLEU **0,1390**; BLEU corpus 0,1412; ROUGE-1 F1 0,3976; ROUGE-2 F1 0,1557;
ROUGE-L F1 **0,2563**. Only 38 unique predictions / 5.352 rows.

Checkpoint: exact resume from step 3000 (epoch 4,637) to epoch 10 (`global_step=7260`).
Seed-44 test is a DIFFERENT holdout from the seed-42 T8 test (8.303 rows, BLEU 0,1640),
so the two numbers are not directly comparable. Not paper-comparable, not human evaluation.

Full protocol: `docs/evaluation/t5-stage1-resume-protocol.md`.
