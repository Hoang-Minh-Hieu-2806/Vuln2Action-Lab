Audit date: 2026-12-17. Repository SHA: `73cc7e6fd26a8173082ce1390f9d3850d9853f73`. E0 source/data read-only.

# Target architecture and versioned contracts

This is DESIGNED, not implemented or approved for execution.

## Paper track and project extension

Paper track: source snapshots -> pair-level records -> CAPEC selection -> flow targets -> Stage1 training; technique-description mapping -> enriched targets -> Stage2 retraining. Author clarification is needed for Stage2 input and exact online topology.

Project extension: Stage1 -> mapping -> Stage2 -> independent workflow checks -> authorized isolated observation. Choose the Stage2 contract explicitly. Option A trains CVE -> enriched target, consistent with current data code; Stage1/mapping remain separate evidence and must not be claimed as model2 conditioning. Option B trains model2 on CVE plus structured flow/mapping context; it meets the requested online chain but is a declared extension. Never feed an old CVE-only checkpoint an untrained input contract.

```mermaid
flowchart LR
  S[Versioned raw sources] --> N[Normalize and validate]
  N --> Split[Immutable CVE-group split]
  Split --> D1[Stage1 examples]
  D1 --> Train1[Approved Stage1 run]
  Split --> Map[Train-only mapping fit]
  Map --> D2[Accepted enriched dataset]
  D2 --> Train2[Approved Stage2 run]
  Train1 --> Reg[Versioned registry]
  Train2 --> Reg
  Q[CVE] --> Resolve[Resolver]
  Resolve --> I1[Stage1 inference]
  Reg --> I1
  I1 --> M[Step candidates]
  M --> I2[Stage2 accepted input contract]
  Reg --> I2
  I2 --> V[Schema and semantic checks]
  V --> Gate[Lab compatibility and approval]
  Gate --> Lab[Bounded allowlisted observations]
  Lab --> Report[Evidence]
```

## Proposed v1 contracts

Each artifact includes schema version, immutable ID, timestamp, producer code SHA, source IDs/hashes. Transformations create new artifacts; migrations preserve originals.

| Contract | Required fields and checks |
|---|---|
| SourceSnapshot | URL, retrieval time, upstream version/date, license record, raw hash/size, transport provenance. Filename latest is not a revision. |
| RawCVE / NormalizedVulnerability | CVE ID, source hash, language/text, observed CWE IDs, separate inferred edges, validation errors, normalization version. |
| Relationship / MappingCandidate | Source/target IDs, observed/inferred origin, method/corpus/model hash, score type, policy, evidence, verification status. |
| SplitManifest | Dataset hash, group keys, immutable member IDs/row hashes, independent split seed, duplicate clusters, exclusions, approved purpose. |
| Stage1Example | Pair/example ID, CVE group, input hash, target CAPEC origin, ordered phases/steps/techniques, split, weak-label status. |
| Stage2Example | Input protocol, Stage1/reference origin, step mapping IDs, enriched target origin, unsupported slots, inherited CVE split. |
| ModelManifest | Model/stage/base revision, tokenizer hashes, parent weights, input/target schemas, dataset/split/run/config/code IDs, weight hashes, decoding/evaluation. |
| ExecutionFlow / AttackSteps | Ordered IDs, conditions, textual actions, grounding, unsupported flags, provider/model/IO hashes. No shell interpolation. |
| ValidationReport | Separate schema/logical/mapping/lab checks; accepted/rejected steps and reasons; no exploitability claim from schema. |
| LabManifest | Product/CVE/version/digest, platform, bounded actions, internal-network policy, limits/timeouts, positive/negative observation, cleanup. |
| EvidenceReport | Correlation ID, stage transitions, all artifact hashes, actual observations, per-step coverage, counterfactual, teardown/errors. |

Registry rejects absent weights, unknown training input, incompatible tokenizer/schema, unapproved lineage or hash mismatch before inference. GUI uses application contracts; no GUI-triggered training or unapproved lab.

## State and error contracts

Track independently DESIGNED, IMPLEMENTED, UNIT_TESTED, INTEGRATION_TESTED, MODEL_GENERATED, SCHEMA_VALIDATED, LAB_READY, LAB_EXECUTED, EXPECTED_OBSERVATION_CONFIRMED, E2E_VERIFIED. Evidence is required for each claimed transition; no later state follows from mere earlier-state success.

E2E_VERIFIED needs one trace linking real accepted Stage1/Stage2 inference, supported mappings, compatible lab, independent expected observation and cleanup. Unsupported model steps stay unsupported even if a generic lab check passes.

Use explicit CVE_ABSENT, SOURCE_UNAVAILABLE, MAPPING_UNAVAILABLE, MODEL_UNAVAILABLE, MODEL_INCOMPATIBLE, GENERATION_TIMEOUT, INVALID_GENERATED_OUTPUT, LAB_INCOMPATIBLE and APPROVAL_REQUIRED states. Preserve source failure versus missing mapping. Reference/rule mode must be chosen/labeled, never a successful MODEL_GENERATED fallback. Log IDs/hashes, not secrets or unnecessary raw exploit content.
