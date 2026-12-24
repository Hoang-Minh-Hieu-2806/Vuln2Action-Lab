# Documentation consistency audit

Audit reconciled README, paper-deviation/research/GUIs docs, defense claims, execution reports, evaluation registry/protocol, model/evaluation outputs, Docker documentation, and code/CI at `73cc7e6`.

| Topic | Current evidence and conflict | D.3 classification / allowed wording |
|---|---|---|
| Stage 1 epoch 30/50 | `training_config.json` says `num_train_epochs=50`, `stop_after_epoch=30`; checkpoint manifest identifies observed epoch 30 / global step. | “Training was configured for up to 50 epochs and stopped at epoch 30.” Do not say 30/50 is paper reproduction. |
| Epoch 6 / 10 / 30 references | The deviation report preserves an older epoch-6 leaked validation observation; seed 44 is the separate epoch-10 resume result; seed 45 is the epoch-30 checkpoint. These are different runs/splits, not conflicting checkpoints for one evaluation. | Date and name the run/split. Do not compare as if all were one held-out protocol; seed-45 test provenance remains unverified. T8 seed 42 is the verified primary test (8.303 rows, BLEU 0,1640); see `docs/bao-cao-do-an-vi.md`. |
| Seeds 42–45 | Registry marks these CLOSED. Seed 45 artifact metadata says validation; notebook intends test input by copying test file to validation filename. | Seeds remain closed/no rerun. Seed-45 metric is validation-labeled with intended test input; provenance `PROVENANCE_UNVERIFIED`. Do not call it verified test. |
| Human evaluation | Current evidence sprint/human status: completed real sheets 0, reviewers N=0. Paper expected 3 experts; one advisor may be planned in another historical section. | “Human evaluation has not been conducted (N=0); planned reviewers are not completed reviewers.” |
| FLAN-T5 | Prepared protocol/notebooks/importer; no Kaggle execution or scores. | NOT EVALUATED. Do not report candidate metrics. |
| SBERT | Evidence sprint says source data/model absent and benchmark blocked/not evaluated. | NOT EVALUATED / BLOCKED by missing inputs and model. Do not imply comparative quality. |
| GUI mode | GUI factory/server defaults and D.3 rehearsal explicitly disable generation and NVD lookup. | “Offline reference-only GUI rehearsal passed on local fixtures/snapshot.” Do not generalize to T5-generated output. |
| T5 generation | Local checkpoint files exist, but no inference was performed in this phase. Historical generated outputs have not been validated. | NOT RUN / NOT VALIDATED. Checkpoint existence is not output evidence. |
| Frozen demo | CLI and frozen artifact both state `SIMULATED`; verification finds 14 hashes. | “Rule-based simulated workflow and frozen artifact integrity verified.” Not a real lab execution or exploit validation. |
| Docker | CI run #81 passed Docker lab integration for the target commit. Older reports saying local Docker was skipped/not run refer to earlier local runs and are historical. | “Remote CI Docker lab job passed in run #81; no local Docker was run in D.3.” |
| `cve-002/003` | README/lab inventories describe these as placeholders / incomplete compared with `cve-001`. | Do not claim three complete runnable labs. |
| Paper alignment 47.7/100 | Evidence sprint and paper-alignment matrix define 52.5/110 as implementation coverage under a repo rubric. | “Implementation coverage score is 47.7/100 under the repository rubric.” Never “47.7% scientific reproduction.” |
| Real vs local/fake records | GUI marks snapshot as local retrieval data, and `CVE-2024-0001..0003` as fake sample fixture. | Always name the actual source/type. Do not imply live NVD verification for a snapshot or sample. |
| Similarity/ranking | GUI calls score not calibrated/not a probability; CAPEC score is a CWE-linked candidate ranking. | Do not call it confidence/probability or CVE→CAPEC ground truth. Ranking policy remains undecided. |
| ExploitDB | Direct exact CVE metadata match and semantic Word2Vec candidates are distinct; model weights/artifact hashes can be unavailable/unverified. | Metadata/candidate evidence only. `is_verified_exploit` remains false; no exploit execution. |

## Historical language retained

Old reports record what was claimed/tested at their own dates, including early Docker skips, older reviewer plans, and seed-45 expectations. They remain intact. This audit does not reinterpret them as current runtime evidence. Use D.3 wording above in a current defense/demo.
