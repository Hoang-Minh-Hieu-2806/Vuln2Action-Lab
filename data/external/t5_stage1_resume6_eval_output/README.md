# Stage 1 epoch 30 — fixed-test evaluation (seed 45)

Source: Kaggle kernel `ttalgies/v2a-t5-stage1-resume6-eval-only` version 1 (`COMPLETE`).
Evaluated checkpoint: `ttalgies/v2a-stage1-resume6-output/final` (`global_step=24510`, epoch 30).
Fixed holdout: seed-45 test, 1.549 CVE. Evaluated **once**, no tuning afterwards.

## Metrics (BLEU sentence, ROUGE F1)

| Metric | Value |
|---|---:|
| BLEU | **0,1080** |
| BLEU corpus | 0,2107 |
| ROUGE-1 F1 | 0,3797 |
| ROUGE-2 F1 | 0,1665 |
| ROUGE-L F1 | **0,2601** |

`eval_status.json`: `status=COMPLETE`, `rows_total=rows_written=1549`, FP32, beam 4.

## Verification

- 1.549 prediction rows, 1.549 unique CVE ids; all 1.549 belong to seed-45 **test**,
  0 train, 0 validation. No score tuning after this run.
- 56 unique predictions / 1.549 rows; 1.486/1.549 outputs contain all three phases.
- `metrics.json` SHA-256: `d7a5461dfb30aea527ac81bace46d3499052c98c09bb948b019e47b3e11acbcf`
- `predictions.jsonl` SHA-256: `8dbfb9c3c907e4be3d94594421e5bd53f629d2faf718a569ebc24d0da84f94ce`

## Reading

Not directly comparable with seed-42 T8 test (8.303 rows, BLEU 0,1640) or seed-44 test
(5.352 rows, BLEU 0,1390): different holdouts, different sizes. Corpus BLEU 0,2107 is
higher than sentence BLEU 0,1080 (sentence averaging is strict).

Still 30/50 epochs, ~176 CAPEC with flow, 2×T4 — **not paper-comparable** to 0,7589.
The low distinct-prediction count remains evidence of mode collapse.

Protocol: `docs/evaluation/t5-stage1-resume-protocol.md`.
