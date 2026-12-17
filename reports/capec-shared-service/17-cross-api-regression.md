# C.4.1 — Cross-API regression

The matrix runs the real Flask and FastAPI application factories and in-process HTTP clients using local data. Responses are produced by the application, not fabricated. Model generation/context retrieval are explicitly isolated as described in report 16.

| Input | Same-method matrix | Different-method matrix | Expected HTTP |
|---|---|---|---|
| CVE-2021-44228 | all four methods | four adjacent method pairs | 200 |
| CVE-2017-5638 | all four methods | four adjacent method pairs | 200 |
| CVE-2014-6271 | all four methods | four adjacent method pairs | 200 |
| CVE-2022-22965 | all four methods | four adjacent method pairs | 200 |
| CVE-2099-12345 | all four methods | four adjacent method pairs | 404, NOT_IN_LOCAL_DATASET |
| CVE-2024-0001 | all four methods | four adjacent method pairs | 200, existing sample record |
| CVE-2024-0002 | all four methods | four adjacent method pairs | 200, existing sample record |
| CVE-2024-0003 | all four methods | four adjacent method pairs | 200, existing sample record |

Assertions separately check HTTP/error status, method ID, candidate count/IDs, order, scores (1e-12 tolerance), provenance/hash, relationship evidence, explanations, source status, and required response fields. Different-method requests compare candidate membership and provenance, not score/order. The sample CVEs remain explicitly sample data; no real-CVE claim is inferred from them.

Separate tests cover unavailable configured sources without fallback, both source-initialization exception classes, POST unavailable status, missing CWE, unknown CWE, empty description validation, indirect CAPEC vs direct ExploitDB semantics, discoverable checkpoint isolation, and GUI rendering. Flask keeps weakness_mapping; FastAPI keeps cwe_mapping. Existing payload names are not renamed to force superficial uniformity.

GUI regression initially found three failures after canonical ranking text was enforced: flow tests built a one-record processed catalog but still ranked against the live 615-record XML. Those fixtures now also provide matching temporary canonical XML. Their selected-ID, reference-flow, generated-flow and context-source assertions were preserved. Real-source GUI and API tests remain in the regression scope.

Related regression covers CAPEC retrieval/selection/pipeline, Flask form/JSON/flow rendering, fresh-clone errors, CVE resolution, and ExploitDB API/GUI contracts. Four Word2Vec tests are intentionally deselected to avoid training/importing a model stack. Existing fake-generation wiring tests run with real T5 tripwires; no PoC snippet is executed.

Runtime verification here means in-process requests through real routes and templates. No deployed server, interactive browser, Docker, external API, real T5, training, exploit or PoC runtime was exercised. Final counts and commands are in report 18.
