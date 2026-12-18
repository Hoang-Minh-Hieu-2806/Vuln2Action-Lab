Audit 2026-12-17; HEAD `abc58c9ad3900490c4186a4baa57a0349530db6a`. Owner-supplied Kaggle status is separate from repository evidence. No downloads/train/eval/API mutation.

# Kaggle run inventory

Statuses in this table are supplied by the owner, not independently queried in this audit. Notebook metadata has no run/version ID, start/end time or status.

| Kernel | Purpose/source | Owner status | Local evidence limitation |
|---|---|---|---|
| `vuln2action-paper-stage1-cve-only-target-fp32` | Initial Stage1 | CANCEL_ACKNOWLEDGED | No run-linked output manifest. |
| `v2a-t5-stage1-resume5-only` | Resume cp16000, t5-base, target, stop epoch25 | COMPLETE | Private seed45 split/cp16000 metadata; output absent locally. |
| `v2a-t5-stage1-resume6-only` | Resume cp20000, t5-base, target, stop epoch30 | COMPLETE | Small config/manifest local; full output weights absent in this path. |
| `v2a-t5-stage1-resume6-eval-only` | Eval target, `--split validation` | COMPLETE | Notebook intended test rows but renamed validation; provenance issue remains. |
| `v2a-t5-stage2-train-only` | t5-base, stage2, target_exploit_techniques, stop epoch5 | COMPLETE | Private `v2a-stage2-split`; trained output absent locally. |
| `v2a-t5-stage2-eval-only` | Stage2 test eval | COMPLETE | Uses stage2 split and train output dataset sources; local eval records only. |
| `v2a-t5-group-split-eval-only` | Stage1 target, split=test | COMPLETE | Run/checkpoint/split linkage not fully local. |

Metadata marks these kernels private, GPU and internet enabled, but not actual runtime hardware or network use. Notebook commands express intent, not proof cells completed. No direct Kaggle API call/download was performed in this audit.
