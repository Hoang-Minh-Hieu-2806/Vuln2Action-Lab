# Integration audit

## Actual component graph

```mermaid
flowchart LR
  UI[Flask GUI] --> GDATA[Local CVE fixture + CAPEC catalog]
  UI --> GSEL[GUI TF-IDF / optional precomputed Word2Vec result]
  UI --> GT5[Optional local T5 generator]
  API[FastAPI] --> PIPE[analyze_cve]
  PIPE --> ING[CVE/CWE records]
  PIPE --> RET[retrieval contexts]
  PIPE --> CAPEC[CAPEC mapping]
  PIPE --> GEN[rule_based default; T5 selectable in settings]
  CLI[CLI] --> PIPE
  MAP[offline technique mapper script] --> EDB[ExploitDB metadata/code connector]
  EDB -. not joined into API pipeline .-> API
  LAB[manifest-based toy lab] --> EXEC[allowlisted executor]
  EXEC --> VAL[validator/evidence]
```

Paper Fig. 3 describes sequential dataset construction, CAPEC selection, T5 flow generation, technique→ExploitDB enrichment/second training, SBERT code retrieval and GUI. Repository modules exist partially, but no single live request demonstrates all stages with traceable provenance.

## Smoke-tested integration

- API CVE list/detail, analysis, reproduction simulation, missing-record response.
- GUI form and JSON route with explicit invalid checkpoint path; reference flow shown, generation unavailable.
- CLI default sample returns SIMULATED.
- Independent local T5 model load/decode on `models/t5-capec-flows`; output not structured.
- Retrieval metrics run in memory.

## Missing links

1. CVE/CWE/CAPEC selection in GUI and API use separate code paths.
2. API analysis does not invoke technique→ExploitDB mapping or SBERT retrieval.
3. The default GUI mapping file is absent from the current reproduction fixture.
4. `sentence-transformers` and its model are unavailable, so SBERT cannot execute.
5. Reproduction executor consumes an allowlisted lab manifest, not arbitrary generated steps; model output is not an executable exploit.
6. Default provider is `rule_based`; frozen demo is not T5 output.

## Evidence needed to call it end-to-end

A single run manifest needs the same input CVE, dataset/snapshot hashes, candidate/rank outputs, T5 checkpoint hash and generated text, technique mapping with source/hash, SBERT rank/threshold, GUI/API response, and validator result. No such complete run was found.
