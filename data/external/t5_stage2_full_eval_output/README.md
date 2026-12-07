# T5 Stage 2 — fixed-test evaluation output

Source: Kaggle kernel `ttalgies/v2a-t5-stage2-eval-only` version 1 (`COMPLETE`).
The kernel's duplicated `Vuln2Action-Lab/` repo clone and the 116 MB test-row file are excluded:
the test rows are reproducible from `ttalgies/v2a-stage2-split` via the frozen seed-43 manifest.

## Files

| Path | Bytes | Role |
|---|---:|---|
| `t5_stage2_outputs/group_split_test_metrics.json` | 820 | Copied fixed-test metrics |
| `t5_stage2_outputs/eval_manifest.json` | 535 | Hashes of final artifacts |
| `t5_stage2_test_eval/eval_status.json` | 295 | `status = COMPLETE`, rows written |
| `t5_stage2_test_eval/metrics.json` | 820 | Original fixed-test metrics |
| `t5_stage2_test_eval/predictions.jsonl` | 10.557.703 | 10.117 generated exploit-enriched sequences |
| `t5_stage2_test_eval/eval_manifest.json` | 535 | Hashes of metrics/predictions/status |

## Verification

- 10.117 prediction rows, 10.117 unique CVE ids; all 10.117 belong to the **test** group of the
  seed-43 split, 0 train, 0 validation. Evaluated exactly once; no tuning afterwards.
- `group_split_test_metrics.json` SHA-256: `3ef032ba9486d9318e95d13e6e3ef4af8b1fa028bc9aba2e8abfe2835a24f1af`
- `predictions.jsonl` SHA-256: `2ada2f351e290a591c0faa7ac3b5d2457ea2f36120497833e0e2b40e344a3a45`
- `eval_status.json` SHA-256: `e150eef901a95e66788f0b9189912be823cad5f8eac605f0eb1e615217a7c38a`

## Metrics (fixed test, 10.117 rows)

BLEU **0,2817**; BLEU corpus 0,3631; ROUGE-1 F1 0,4333; ROUGE-2 F1 0,2992; ROUGE-L F1 **0,3711**.
Only **32 unique predictions / 10.117 rows** — mode collapse remains.

This is a different task from stage 1 (`target_exploit_techniques` instead of full `target`),
so it is NOT directly comparable with stage-1 BLEU 0,1640 or with the paper's 0,7589.
Not a human evaluation and not a full reproduction.

Full protocol: `docs/evaluation/t5-stage2-protocol.md`.
