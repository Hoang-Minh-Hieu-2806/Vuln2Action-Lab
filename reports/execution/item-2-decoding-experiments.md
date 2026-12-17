# Item 2 — Local checkpoint decoding probe

Status: **NOT RUN — resource gate not met safely**.

The intended local checkpoint is `data/external/stage1_ttalgies/t5_stage1_paper_target_fp32/checkpoint-3465`, a 891,644,712-byte FP32 T5-base weight file. Torch, Transformers and SentencePiece are installed. However, the machine reported only 2,801,060 KB free physical memory (about 2.67 GiB) at the resource check. The project's baseline decoding uses up to 4 beams and a 256-token generation budget. Loading the T5-base model and retaining beam-generation caches at that budget does not leave a reliable memory margin on this machine; no model load was attempted.

This is a safety/resource decision, not a failed inference. Fake-model tests validate the code path but do not prove this actual checkpoint loads or generates. The remote T8 group-split checkpoint used for the stored 8,303 predictions is not present locally, so those predictions cannot be regenerated for a decoding sweep.

The required same-sample comparison table is therefore not populated with invented values:

| Configuration | Unique predictions | Avg length | Phase completeness | BLEU/ROUGE | Status |
|---|---:|---:|---:|---:|---|
| Baseline (4 beams, max 256 new tokens) | — | — | — | — | NOT RUN |
| No-repeat n-gram 2 | — | — | — | — | NOT RUN |
| No-repeat n-gram 3 | — | — | — | — | NOT RUN |
| Repetition penalty 1.1 | — | — | — | — | NOT RUN |
| Beam 1 / 2 | — | — | — | — | NOT RUN |
| Combined control | — | — | — | — | NOT RUN |

No decoding configuration was selected or recommended. Run a same-sample comparison only on a machine with an adequate memory margin and record the exact model hash/config. The pre-existing fixed T8 test must not be reused to tune or select decoding parameters.
