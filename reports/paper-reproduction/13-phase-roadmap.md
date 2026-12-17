Audit date: 2026-12-17. SHA: `73cc7e6fd26a8173082ce1390f9d3850d9853f73`. E0 design only.

# E1-E6 roadmap

| Phase | Dependency and deliverable | Acceptance |
|---|---|---|
| E0 | Paper/source/resource audit complete. | Owner accepts findings; no execution approval implied. |
| E1 | Approved source/license recovery; schemas; deterministic normalization; immutable CVE-group split; leakage report; Stage1/2 contract drafts. | Data acceptance, no training. |
| E2 Stage1 | E1 acceptance + separate resource approval; train and evaluate lineage-pinned Stage1. | Model manifest/results. |
| E3 | E1 mapping data + approved scope; train-only fit, direct/TFIDF/W2V/SBERT evaluation, mapping review, enriched corpus. | Mapping and leakage acceptance. |
| E2 Stage2 continuation | E3 accepted + resource approval. | Stage2 manifest and matched eval. |
| E4 | Accepted Stage1/2, mappings/contracts; registry/orchestrator/validator/evidence. | Actual two-model output trace; stop before lab execution. |
| E5 | E4 acceptance + separate lab approval. | Pinned isolated lab, expected/negative observations, cleanup. |
| E6 | Frozen artifacts/protocol. | Generation/mapping/lab metrics, independent human review, deviations and reproducibility package. |

## Dependency conflict

User phase ordering puts Stage2 training in E2 before E3 builds its enriched input; these dependencies form a cycle. Proposal: split E2 into Stage1 and Stage2 continuation around E3. Alternative: E1 builds provisional mapping data, making E3 a later evaluation/refinement. Owner must approve one and decide Stage2 input (CVE-only versus generated-flow context). No silent reorder.

Next phase after explicit approval: E1 source-recovery planning with no downloads initially; define source/version/license records, schemas, new namespace and non-overwrite rules. Seek separate approval for each download/rebuild. No training command is authorized here. Recheck Git/process state before every phase.
