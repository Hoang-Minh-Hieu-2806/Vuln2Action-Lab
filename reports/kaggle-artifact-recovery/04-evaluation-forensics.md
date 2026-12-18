Audit 2026-12-17; HEAD `abc58c9ad3900490c4186a4baa57a0349530db6a`. Owner-supplied Kaggle status is separate from repository evidence. No downloads/train/eval/API mutation.

# Evaluation forensics

| Output | Local record | Split/provenance conclusion |
|---|---|---|
| Stage1 resume6 | 1,549 predictions; metrics says validation | Notebook copied intended flow_test to flow_validation then invoked `--split validation`; source split and eval manifest absent. `SEED_45 = PROVENANCE_UNVERIFIED`, not verified test. |
| Stage1 resume5 | No run-linked evaluation artifact found | COMPLETE training status is not evaluation. |
| Stage2 seed43 | Local predictions ~10.6MB and metrics/manifests; historical README reports 10,117 rows | Source rows excluded; rely only on historical documented checks, no re-verification or rerun here. |
| Group split | Notebook invokes test; local historical outputs exist | Exact checkpoint/output and group-membership linkage must be recovered; prior reports remain historical. |

`scripts/evaluate_t5.py` defines BLEU/ROUGE and records split/checkpoint/input/output hashes when manifest exists. A notebook command does not prove it ran. Without manifest linked to weight hash, metrics cannot identify exact weights. Prior docs note duplicate risks in older validation and group-split intent; no dataset scan was run here. COMPLETE job status does not prove split validity, quality, artifact integrity or model lineage. No metrics changed and no evaluation rerun.
