Audit date: 2026-12-17. SHA: `73cc7e6fd26a8173082ce1390f9d3850d9853f73`. E0 design only.

# Risk register

| ID | Severity | Evidence | Mitigation/gate |
|---|---|---|---|
| R1 | Critical | Seed45 split provenance unavailable; evaluator labels validation. | Preserve closed; recover authenticated source or exclude. |
| R2 | High | No authenticated author data/config/code found; paper says data on request. | Approval for author contact, license and recovery. |
| R3 | High | Data window, CVE-CWE pair unit, exact T5 and Stage2 topology ambiguous. | Clarification/decision log before dataset/model. |
| R4 | High | W2V mapper fits background on all flow techniques before row splitting. | Train-only fit or preregister transductive study. |
| R5 | High | W2V CLI threshold not forwarded but recorded. | E3 fix and boundary test before accepting mappings. |
| R6 | High | No complete Stage1-mapper-Stage2 runtime edge. | Contracts/registry and approved real inference trace. |
| R7 | High | Lab checks one allowlisted command, not all model steps. | Per-step evidence adapter/coverage. |
| R8 | High | Existing labs are toy; cve-001 compose shared network; egress not proven. | New pinned lab, threat model and approval. |
| R9 | Medium | CAPEC3.9/CWE5.0 do not establish paper snapshot. | Freeze source/license and sensitivity analysis. |
| R10 | Medium | ExploitDB date max2026-12-31, no year filter. | Separate paper-window snapshot with license review. |
| R11 | Medium | D3 called cve-002/003 placeholders despite current toy simulators. | Additive correction; do not call them real-CVE labs. |
| R12 | Medium | Paper mapping winner and human aggregation conflict. | Preserve source statements; no inferred winner/formula. |
| R13 | Medium | ~2.09GiB free RAM, no NVIDIA observed. | Recheck and resource gate. |
| R14 | Medium | Snapshot/PoC licenses unverified. | License review before redistribution/use. |
| R15 | Medium | Historical datasets/test cases exposed. | New split/duplicate audit; historical sets regression only. |

No risk was ?mitigated? by training, downloads or lab execution in E0.
