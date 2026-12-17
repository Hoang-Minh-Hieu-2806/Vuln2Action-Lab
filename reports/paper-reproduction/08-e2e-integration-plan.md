Audit date: 2026-12-17. SHA: `73cc7e6fd26a8173082ce1390f9d3850d9853f73`. E0 design only; no implementation or experiment.

# Runtime integration audit and plan

## Connection matrix

TEST SOURCE PRESENT means inspected/discovered tests exist; it is not a fresh passing run. Historical observations are identified separately. Runtime column refers to E0.

| Connection | Implementation | Test evidence available | E0 runtime |
|---|---|---|---|
| GUI/API -> local resolver | Implemented | `test_cve_resolution.py`, GUI/API tests | NOT_RUN |
| CWE -> policy CAPEC candidate/selection | Implemented | CAPEC closure/shared API/D13 tests | NOT_RUN |
| Description -> configured T5 -> parsed flow | Partial one-checkpoint provider | `test_generation_t5.py`, `test_t5_dataset.py` use controlled fixtures/mocks | NOT_RUN, no model loaded |
| Stage1 generated steps -> live mapping | Missing integrated chain; offline mapper exists | Mapper unit tests, not this online edge | NOT_RUN |
| Live mapping -> Stage2 configured model | Missing | No complete edge evidence established | NOT_RUN |
| Stage2 -> typed workflow | Partial parser/types, no registered Stage2 online contract | Parser/workflow tests | NOT_RUN |
| Workflow -> compatible real-CVE lab | Partial manifest dispatch; proposed CVE lab absent | `tests/integration/test_pipeline.py` is not real-model proof | NOT_RUN |
| Generated steps -> individual validated observations | Missing full coverage; fixed allowlisted action | Executor/lab tests check guarded behavior | NOT_RUN |
| Lab -> counterfactual -> evidence/cleanup | Implemented teaching-lab mechanism | Docker tests for cve-001; historical CI81 reported success | NOT_RUN |
| All edges, one provenance trace | Missing complete two-stage trace | Existing evidence-provenance tests cover narrower contract | NOT_RUN |

Source anchors: `pipeline/analyze.py:104`, `generation/t5.py:58`, `:308`, `:357`, `pipeline/run.py:32`, `reproduction/executor.py:20`, `domain/workflow.py`. Source AST/hashes saved separately.

## Proposed minimal integration sequence

1. Define contracts/registry independently of GUI. Require exact model stage, trained input protocol, tokenizer/config/weights and dataset lineage before inference. An empty checkpoint plus t5-small base fallback is smoke-only, not accepted research generation.
2. Implement one explicit orchestration service with dependency-injected resolver, Stage1, mapper, Stage2, validator and evidence sink. It must not train embeddings/models during requests, auto-download models, or trigger Docker.
3. Give every request one correlation ID, immutable input/output hashes and timestamped stage transitions. Preserve source/provenance and original errors on partial failure.
4. Add Stage1 model adapter returning ordered flow plus generated/reference status. Keep returned CAPEC reference context distinct; current training input is CVE description only.
5. Add per-step mapping adapter with rejection/unsupported states. Resolve the accepted Stage2 input variant before integrating it. Do not make legacy checkpoints appear compatible by changing only labels.
6. Validate schema, ordering, references, conditions and allowlisted lab compatibility separately. Model text cannot become shell/argv. A valid schema is not LAB_READY.
7. Add authorized lab handoff as a separate operation. The GUI displays workflow and evidence state; lab execution needs a distinct capability/approval path.
8. Produce final evidence showing actual provider/model versions and supported-step fraction. A reference or simulated fallback cannot yield E2E_VERIFIED.

## Tests and actual proof required

Contract tests with deterministic fake adapters prove routing/failure propagation only. Include source unavailable, missing CVE, missing mapping, absent/corrupt/incompatible checkpoint, unknown tokenizer/schema, timeout, malformed/unsupported generation, duplicate/stale response and partial report behavior. Use no-network/model-constructor spies in API/GUI suites.

After separate resource approval, run accepted checkpoints locally in the same orchestration path, recording actual Stage1 and Stage2 outputs, hashes, latency and peak resource measurements. This reaches MODEL_GENERATED only. Then independent validator proof reaches SCHEMA_VALIDATED; later approved lab run may reach EXPECTED_OBSERVATION_CONFIRMED. E2E_VERIFIED additionally requires linkage to all supported generated steps and negative control/cleanup.

Retain legacy API fields/method/score semantics and source URL protection. Schema evolution must be additive/versioned. No silent replacement of reference data or generated output. Planned code areas: domain contracts, generation adapters/registry, mapping adapter, pipeline orchestration and focused tests, then GUI/API adapters. Exact file list must be approved and preflighted at the beginning of E4.
