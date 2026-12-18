Audit 2026-12-17; HEAD `abc58c9ad3900490c4186a4baa57a0349530db6a`. Owner-supplied Kaggle status is separate from repository evidence. No downloads/train/eval/API mutation.

# Recovery plan; nothing downloaded

| Artifact | Classification | Minimum recovery |
|---|---|---|
| checkpoint-3465 / 1386 | AVAILABLE_LOCAL, hash verified; PROVENANCE_UNVERIFIED | Link full hash to exact run/version, parent, tokenizer, dataset/split lineage; later safe load on >=6GiB host. |
| resume5 trained output | MISSING_LOCAL; RECOVERY_BLOCKED | Owner retrieves exact version output later; verify weights/config/tokenizer/logs/hashes. |
| resume6 trained output | Small manifest/config local; full weights MISSING at expected path | Retrieve exact bundle; compare all expected hashes and run ID. |
| resume6 eval | Predictions/metrics/status local; split PROVENANCE_UNVERIFIED | Recover immutable split/member manifest and missing eval manifest; never relabel. |
| Stage2 trained output | MISSING_LOCAL; owner status COMPLETE only | Retrieve checkpoint/config/tokenizer, run version, enriched dataset/mapping lineage and split manifest. |
| Stage2 evaluation | Historical local outputs; run-to-checkpoint linkage incomplete | Verify artifact manifest/checkpoint hash/source split; no rerun. |
| Group split evaluation | Historical local output; lineage incomplete | Exact group membership, duplicate audit and checkpoint identity. |

Recovery should be owner initiated from a pinned kernel version into a new non-overwriting directory. Preserve original bundle read-only; hash before extraction. Do not unpickle optimizer state for inference; no unrestricted pickle. No API/download performed.
