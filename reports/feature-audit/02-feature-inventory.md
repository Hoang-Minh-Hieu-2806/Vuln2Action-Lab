# Feature inventory

Statuses describe evidence in this audit, not just code presence. `VERIFIED` means exercised in an applicable runtime check; `TESTED-LIMITED` means unit/mock/small historical evidence only; none asserts scientific validity.

| ID | Capability | Status | Evidence / limit |
|---|---|---|---|
| F01 | Load CAPEC catalog | VERIFIED | GUI health reported 615 entries |
| F02 | Local CVE list/detail | VERIFIED | 3 local CVEs; API detail and unknown path exercised |
| F03 | TF-IDF CAPEC selection | VERIFIED | API and GUI sample selected CAPEC-591 |
| F04 | Retrieval evaluation harness | VERIFIED | 9 cases, 31 docs, run in memory; not paper CAPEC accuracy |
| F05 | Local T5 checkpoint load/decode | VERIFIED | `models/t5-capec-flows`; poor unstructured output |
| F06 | Flask reference GUI | VERIFIED | localhost TestClient; reference and generated fields distinct |
| F07 | FastAPI analysis/simulation | VERIFIED | 200 analysis and SIMULATED reproduction responses |
| F08 | CLI default simulation | VERIFIED | JSON smoke exit 0, `rule_based`, SIMULATED |
| F09 | CVE/CWE relation handling | PARTIALLY VERIFIED | parse/missing/unmapped cases tested; current production fixture tiny |
| F10 | NVD client/parser | TESTED-LIMITED | unit tests use fake session; no live request in audit |
| F11 | CWE/CAPEC XML parsing | TESTED-LIMITED | fixture/unit coverage; local catalog available |
| F12 | CAPEC candidate generation | PARTIALLY VERIFIED | candidate union/ranking exists; paper-scale source unavailable |
| F13 | Independent CAPEC top-1 accuracy | PARTIALLY VERIFIED | benchmark tooling exists; label circularity/coverage restrict claims |
| F14 | Word2Vec CAPEC method | TESTED-LIMITED | optional implementation and local small test; not equivalent to paper corpus/evaluation |
| F15 | T5 Explore/Experiment/Exploit structure | PARTIALLY VERIFIED | parser handles phase structure, actual inference omitted all three |
| F16 | T5 BLEU/ROUGE paper protocol | PARTIALLY VERIFIED | evaluation artifacts/scripts exist; protocol/data/model comparability not established |
| F17 | T5 Stage 1 training pipeline | IMPLEMENTED—NOT VERIFIED | training scripts/metadata exist; not rerun here |
| F18 | T5 Stage 2 enriched training | IMPLEMENTED—NOT VERIFIED | data/eval scripts and historical artifact; not rerun in this audit |
| F19 | T5 vs FLAN-T5-base | NOT IMPLEMENTED | no comparable FLAN-T5-base experiment verified |
| F20 | Technique extraction | PARTIALLY VERIFIED | flow parsing/enrichment code and unit tests; quality on paper cases unmeasured |
| F21 | Technique→ExploitDB mapping | PARTIALLY VERIFIED | mapper scripts/code; small/local source coverage |
| F22 | Full ExploitDB metadata ingestion | IMPLEMENTED—NOT VERIFIED | parser exists; complete snapshot absent from current project dataset |
| F23 | SBERT ExploitDB runtime | BLOCKED | dependency/model unavailable; fake encoder unit tests only |
| F24 | Exploit code source/path/hash retrieval | PARTIALLY VERIFIED | constrained connector and provenance code; tiny cached example, not benchmark |
| F25 | API→SBERT/ExploitDB integrated route | NOT IMPLEMENTED | API analysis has no complete mapping/retrieval endpoint |
| F26 | GUI→complete mapping chain | PARTIALLY VERIFIED | UI renders available references; default stage2 mapping file absent in fixture |
| F27 | GUI default paper checkpoint inference | IMPLEMENTED—NOT VERIFIED | checkpoint path configured; audit smoke explicitly disabled large checkpoint |
| F28 | API input validation | PARTIALLY VERIFIED | nonblank model validation; no strict CVE ID regex |
| F29 | Reproduction executor safeguards | TESTED-LIMITED | allowlist/argv/local-only/timeout/teardown contract tests; no execution in audit |
| F30 | Live cve-001 toy lab | TESTED-LIMITED | prior frozen PASS artifact and same-SHA remote CI; not run locally now |
| F31 | cve-002/cve-003 lab fixtures | MOCK / PLACEHOLDER | manifests identify placeholder labs; no vulnerable/patched service |
| F32 | Frozen demo artifact verification | VERIFIED | verifier PASS, 14 hashes; verdict remains SIMULATED |
| F33 | Human study (20 CVE × 3 experts) | NOT IMPLEMENTED | no reviewer scores/consensus |
| F34 | Paper A100 resource measurements | NOT IMPLEMENTED | no comparable A100 measurements |
| F35 | Paper-scale raw dataset availability | NOT AVAILABLE | local project data not equivalent to paper counts/cutoffs |
| F36 | GUI/API workflow integration | PARTIALLY VERIFIED | both surfaces work independently; no unified complete stage chain |
| F37 | “semantic” retrieval label | FALLBACK ONLY | implementation is lexical word/character TF-IDF blend, not SBERT |
| F38 | SBERT unit-test encoder | MOCK / PLACEHOLDER | mapper tests inject a fake encoder; this is not evidence of model runtime |

Counts across 38 rows: VERIFIED 9; PARTIALLY VERIFIED 11; TESTED-LIMITED 5; IMPLEMENTED—NOT VERIFIED 4; NOT IMPLEMENTED 4; MOCK / PLACEHOLDER 2; NOT AVAILABLE 1; BLOCKED 1; FALLBACK ONLY 1. These are inventory counts, not a completion percentage. F31 and F38 are the two mock/placeholder entries.
