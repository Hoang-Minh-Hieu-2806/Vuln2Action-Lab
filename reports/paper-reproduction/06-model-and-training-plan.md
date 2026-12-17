Audit date: 2026-12-17. SHA: `73cc7e6fd26a8173082ce1390f9d3850d9853f73`. E0 read-only inventory; no dataset/model acceptance implied.

# Model inventory and training design

## Artifact verdicts

No model was loaded, downloaded or run. Weight sizes/config presence are not loadability or accepted provenance. Large weights were not rehashed in E0; prior hashes are historical unless separately identified. Evidence: `artifact-inventory.json`, `model-config-inventory.json`, source AST inventory.

| Model/artifact | Available in audited roots? | Provenance / evaluation | Loadable / compatible? | New-study verdict |
|---|---|---|---|---|
| Stage1 checkpoint-1386, `data/external/stage1_ttalgies/t5_stage1_paper_target_fp32/` | Config + 891,644,712-byte weights | Legacy training lineage/split exposure not independently reconstructed | NOT_TESTED; paper equivalence unverified | Preserve; forensic/smoke reuse only after gate, no approved new-study initialization. |
| Stage1 checkpoint-3465, same root | Config/tokenizer + 891,644,712-byte weights | Historical epoch5/global step3465, legacy data; do not conflate later resume artifacts | NOT_TESTED | Retrain from approved base for clean study unless full lineage proves eligibility. |
| `data/external/resume_cp3465/` | Training/eval metadata | Historical6-epoch protocol; inventory does not establish complete final weights there | NOT_TESTED | Historical only; recover immutable parent/data/run artifacts. |
| Stage1 resume epoch10/seed44 | `t5_stage1_resume_output/` config/manifest, eval artifacts; final weights not observed there | Manifest records final weights but does not establish local availability; seed44 CLOSED | NOT_TESTED | No rerun/retune; not accepted for new held-out study. |
| Stage1 resume epoch30/seed45 | `t5_stage1_resume6_output/` small config/manifest; final weights not observed there | Training manifest claims final weight SHA; evaluation PROVENANCE_UNVERIFIED | NOT_TESTED | Preserve; no verified fixed-test claim, no silent checkpoint download. |
| Stage2 historical | Notebook + `t5_stage2_full_eval_output/` predictions/metrics | README reports seed43, epoch5, target_exploit_techniques; original sources not fully present | Local trained weights not observed; NOT_TESTED | Recover provenance or train new accepted Stage2 after enrichment approval. |
| `models/t5-capec-flows/` | 242,041,896-byte weights + config/tokenizer | Small CAPEC-flow smoke artifact, not established paper CVE-trained model | NOT_TESTED | Unit/smoke candidate only; not research Stage1/2 replacement. |
| FLAN-T5 BASE | Notebook scaffold | No completed trained/eval artifact observed | NOT_TESTED | New matched baseline requires separate approval. |
| W2V CAPEC/exploit | Code trains local embeddings; precomputed ranking artifacts | Defaults and corpus fit inspectable, persisted approved model lineage not established | No fit/load run E0 | Fit training-only corpus and persist model/config/version under E3. |
| SBERT | Code default all-MiniLM-L6-v2 | No pinned compatible model/relevance benchmark established in audited roots; external caches not exhaustively scanned | NOT_TESTED | Inventory cache/revision offline before authorized load/download. |

## Configuration inventory

| Source | Observed setting | Interpretation |
|---|---|---|
| Paper pp7/9/10 | T5 family, LR5e-5, AdamW, cross-entropy,50epochs,80/20, A100 | Exact T5 size/revision, lengths, batch, seed and full schedule NOT_SPECIFIED. |
| `scripts/train_t5.py` | t5-base; stage1/2 flag; target_techniques default; lengths256; batch8/accum4; LR5e-5; warmup.1;50epochs; optional include_capec false | Configurable implementation choices, not all paper defaults. Stage flag alone does not enforce lineage/semantics. |
| Legacy resume config | t5-base; target full target; input/target512; batch8/accum4; LR5e-5;50 planned, stop6; train44,331/val11,089 | Old row counts/config metadata only, not independently accepted split. |
| Seed44 resume config | Same family/full target/512; stop10/50; train46,440/val3,628 | Optimizer RNG seed42 is distinct from split identifier44. |
| Seed45 resume config | Same family/full target/512; stop30/50; train52,280/val1,591; parent cp20000 | Optimizer seed42 is distinct from split45. No run repeated. |
| `config/models.yaml` | t5-small base, empty checkpoint, CPU, maxinput512/newtokens256,beam4,allow_downloadfalse | Untuned smoke fallback cannot be called accepted trained Stage1/2. |
| W2V implementation | 100 dimensions,window5,10epochs,skip-gram,min_count1,workers1,seed42 | Local choices; deterministic corpus ordering/environment still needed. |
| SBERT script | all-MiniLM-L6-v2, threshold0,batch64,CPU | Local choice, no paper-calibrated threshold. |

## Proposed training protocol, not yet approved

First accept an immutable new dataset and target/input contract. Recover the author's exact T5 identifier/config if possible; otherwise register t5-base as an explicit deviation and pin repository revision/tokenizer files. Do not retroactively call it exact reproduction. Decide full phases/steps/techniques target versus reduced target and Stage2 parent/input before a run.

Train Stage1 from approved base, never from an old checkpoint whose training membership overlaps the new test. Preserve parent/config/dataset/split/code hashes, environment lock, RNG seeds, optimizer/scheduler state and stop reason in an append-only run directory. Pilot shape/memory only after resource approval. Resume only with same dataset/schema/config compatibility; new data means a new documented experiment, not silent resume.

Stage2 must wait for E3 mapping/enrichment acceptance. If input is model-generated Stage1 flow, use training-only out-of-fold/appropriate approved generated inputs to control exposure bias; identify reference-conditioned versus generated-conditioned rows. If retaining CVE-only input, do not claim Stage1 contextual conditioning. Parent fresh-base versus Stage1 warm-start is a preregistered choice, not a result-driven selection.

Validation selects allowed configuration using only approved development data. Test is scored once after model/decoding/config freeze. Report BLEU/ROUGE signatures, schema/step coverage, unsupported steps and mapping quality, not just text similarity. FLAN comparison uses matched budgets/task/splits. Human scores cannot be inferred from automated metrics.

No seed42-45 reruns, weight overwrites or training started. Precise launch commands must be generated only after an accepted protocol/artifact namespace; current default scripts are not a safe authorization-free reproduction command.
