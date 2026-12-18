Audit 2026-12-17; HEAD `abc58c9ad3900490c4186a4baa57a0349530db6a`. Owner-supplied Kaggle status is separate from repository evidence. No downloads/train/eval/API mutation.

# Stage1 artifact audit

| Candidate | Local availability and integrity | Provenance/compatibility |
|---|---|---|
| checkpoint-3465 | `data/external/stage1_ttalgies/t5_stage1_paper_target_fp32/checkpoint-3465/model.safetensors`, 891,644,712 B /850.339 MiB, SHA256 `966d29384dc6217d429847195ee91754daa0d00f40ffd6a70e1f7881ef55fdc3`; config/tokenizer and optimizer/scheduler/RNG files present. SafeTensors weights. | Static T5 config d_model768, 12+12 layers, vocab32128. No run ID/hash link proving resume6 output identity. |
| checkpoint-1386 | Same parent, 891,644,712 B, SHA256 `bbe916337e726ed8c922288c3f5dec4eb7bb60c61c6bec7239985c70388861f4`; verified in prior load-only audit. | Earlier checkpoint label is not proof it is inferior or the correct run. |
| resume6 output | Local `training_config.json` and `checkpoint_manifest.json`, but no full weights at that path. | Metadata claims epoch30/50, train52280/val1591, parent cp20000, optimizer seed42. Expected manifest hashes do not prove local output identity. |
| resume5 output | Missing local output directory/weights. | Notebook says resume cp16000, stop epoch25; COMPLETE status alone does not establish recoverability. |

Notebook names do not establish either local candidate corresponds to resume5/6. No Kaggle version-linked output SHA is local. Resume6 is not assumed better because it is newer.

Prior load-only audit skipped loading because RAM was below6GiB. Config/tokenizer/tensor-key compatibility remains unverified. Installed Transformers5.22.0 conflicts with project constraint `<5`. Minimum recovery: exact kernel version/run ID, weights, config/generation config, tokenizer, logs/stop reason, parent hash, training config, dataset/split hashes, tokenizer/base revision, evaluation manifest. Optimizer state only if resuming training, a separate task.
