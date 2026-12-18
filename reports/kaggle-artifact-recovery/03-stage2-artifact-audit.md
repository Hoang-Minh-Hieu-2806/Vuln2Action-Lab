Audit 2026-12-17; HEAD `abc58c9ad3900490c4186a4baa57a0349530db6a`. Owner-supplied Kaggle status is separate from repository evidence. No downloads/train/eval/API mutation.

# Stage2 artifact audit

Notebook code specifies t5-base, `--stage 2`, target `target_exploit_techniques`, max lengths512/128, LR5e-5, batch8/accum4, stop epoch5/50, private `ttalgies/v2a-stage2-split`. Eval specifies split=test, beam4/batch4 and depends on split plus train-output datasets. These are intended parameters, not authenticated run logs.

No trained Stage2 weight bundle was found in inspected local Stage2 output paths. Local predictions/metrics/status/manifests are historical evaluation artifacts. Thus weights are MISSING_LOCAL; Kaggle output availability is not established by COMPLETE status. Architecture is commanded as t5-base, but actual loaded config/tokenizer/hash unavailable.

Current enrichment code retains CVE description as input and changes target to enriched techniques. Online pipeline has one generator and no proven Stage2 consumer. Compatibility with Stage1 output is not established. Group independence requires exact split members, CVE grouping, duplicate analysis, dataset hash and checkpoint parent lineage; split=test label alone is insufficient. Do not rerun closed seed43. Minimum recovery: checkpoint bundle/config/tokenizer, run logs/config, enriched dataset and mapping hashes, group split membership, parent/base revision, output and evaluation manifests.
