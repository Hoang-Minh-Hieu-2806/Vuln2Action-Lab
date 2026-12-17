Audit date: 2026-12-17. Repository SHA: `73cc7e6fd26a8173082ce1390f9d3850d9853f73`. E0 source/data read-only.

# Current architecture and runtime boundaries

```mermaid
flowchart TD
  R[Raw catalogs and optional NVD] --> B[Dataset builder]
  B --> C[CAPEC TF-IDF / Word2Vec]
  C --> F[CAPEC weak flow targets]
  F --> T1[Stage1 training script]
  F --> M[Offline technique-description mapper]
  M --> D2[Enriched targets, CVE input retained]
  D2 --> T2[Stage2 training script]
  U[GUI/API CVE] --> V[Resolver]
  V --> S[Shared CAPEC/reference selection]
  V --> G[One optional T5 checkpoint or reference/rule provider]
  S --> UI[GUI context and artifact metadata]
  G --> UI
  P[Typed analyze pipeline] --> G
  P --> L[Manifest planner]
  L --> X[Fixed allowlisted lab validator]
  X --> E[Execution evidence]
```

Arrows are inspected code connections, not all verified runtime executions. No inspected chain performs Stage1 output -> live per-step mapper -> configured Stage2 output -> per-step lab observation.

| Block | Evidence | Actual state / limitation |
|---|---|---|
| Ingestion/normalization | `connectors/reproduction.py`, `cve_resolution.py`, `utils/cwe.py` | Readers/source labels exist; raw inventory incomplete for reproduction. |
| Canonical CAPEC | `mapping/shared_capec.py`, `retrieval/capec.py` | Policy-aware candidate helper used in `pipeline/analyze.py:83`; shared normalization. Candidate pool and scored ordering distinct. |
| Research rankers | `mapping/tfidf.py`, `word2vec.py` | W2V learns from supplied corpus; shared legacy/direct/unified TF-IDF IDs not interchangeable. Ranking policy UNDECIDED. |
| Flow data | `generation/flow_dataset.py:203` | Train/validation builder; drops unmapped/no-flow rows; CAPEC-derived weak targets, not expert per-CVE traces. |
| Enrichment | `flow_dataset.py:111`, mapping script | Truncated retrieved descriptions replace techniques; unmatched text retained; input remains CVE description. |
| Loader | `generation/t5.py:308` | Lazy local-only load; not instantiated E0. `config/models.yaml` t5-small fallback differs from trainer t5-base. |
| Input | `generation/t5.py:58` | Description only, contexts deliberately omitted; adding context without compatible training breaks protocol. |
| Flask | `gui/app.py:289`, `:405`, `:555` | Reference-only default; optional single checkpoint; reference context not generated context. |
| CLI/API analysis | `pipeline/analyze.py:104` | Retrieves contexts, calls one generator, then CAPEC resolution; no Stage2 trigger. |
| Reproduction | `pipeline/run.py:32`, planner/executor/validator | CVE-ID lab selection; allowlisted commands; simulation default. |
| Evidence | `domain/workflow.py`, `evidence/` | Provider/checkpoint fields; full two-model/data/mapping lineage and correlation ledger incomplete. |

Paths abbreviated above are under `src/vuln2action/`.

## Material source findings

1. **Transductive mapping risk:** `scripts/map_techniques_exploitdb.py` reads the entire flow dataset, derives all target techniques and supplies them to Word2Vec before splitting enriched rows. If held-out rows are included, their target content influences learned embeddings. This is a protocol risk, not a measured leakage rate or proof every historical run used that input. Fit only on approved training content or preregister a separate transductive study.
2. **W2V threshold wiring:** script passes `--threshold` to SBERT but calls W2V `map_many`, whose `rank_many(top_k=1)` receives no threshold; stats nevertheless record the argument. A nondefault cutoff is not enforced on this path. E3 needs remediation/test; E0 does not fix source.
3. **Unit of analysis:** pair builders exist but candidate/prediction/flow construction commonly reduce to one CAPEC per CVE. Establish pair-level lineage/cardinality before dataset acceptance.
4. **Narrow lab PASS:** executor selects one allowlisted command using hints or fallback. `steps_executed` counts setup/validate/teardown commands, not validated model steps. Fixed counterfactual PASS cannot prove every generated step, mapping or two-model integration.
5. **Additive historical correction:** cve-002/003 currently have toy target/validator code and ready manifests. Prior D3 called them placeholders. They are implemented teaching simulators, not demonstrated real-CVE labs. D3 remains unchanged.

## Tests and historical evidence

Relevant existing sources: `test_capec_closure.py`, `test_capec_shared_api_contract.py`, `test_generation_t5.py`, `test_flow_dataset.py`, `test_evidence_provenance.py`, `tests/integration/test_pipeline.py`, `test_docker_lab.py`. Tests were not run in E0. Docker integration explicitly covers only fake sample CVE-2024-0001/cve-001. CI source has Python3.11/3.12 and Docker job/always teardown. CI81 success is historical, not a new E0 run or evidence all labs executed.

No GUI/CLI/model/lab runtime was executed in E0. Existing runtime evidence is not upgraded to E2E_VERIFIED.
