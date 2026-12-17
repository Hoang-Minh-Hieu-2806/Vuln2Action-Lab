# Paper alignment

Source of truth: Shalini Kumari and Geeta Yadav, “Vuln2Action: An LLM-based framework for generating vulnerability reproduction steps and mapping exploits,” *Journal of Information Security and Applications* 99 (2026), 104420; supplied 13-page PDF `../../../Bài báo để làm dựa trên.pdf`. Page references are PDF page numbers.

| Paper section | Paper requirement | Repository implementation and evidence | Status / deviation |
|---|---|---|---|
| §3.1, p5: datasets | NVD CVEs indexed 2023; ExploitDB 1999–2023; 114,560 CVE, 28,831 CVE-CWE, 46,575 CWE-CAPEC, 915 CWE, 1,024 CAPEC | XML parsers/build scripts exist; local runtime fixture has 3 CVEs; full NVD/ExploitDB snapshots not present in standard project data | PARTIAL; counts/cutoff not reproduced |
| §3.1–3.2, pp5–7: CAPEC | TF-IDF, Word2Vec, cosine; candidates; manual 100 cases, two researchers, consensus, one CAPEC per CVE | Candidate ranking and both methods exist; small fixture smoke; benchmark concerns circular labels/coverage | PARTIAL; no equivalent independent 100-case evidence |
| §3.3, pp7–8: T5 flow | Generate Explore/Experiment/Exploit execution flow | T5 train/inference/parser code exists; one actual local inference was unstructured and omitted all three phases | PARTIAL; functionality runtime exists, output quality insufficient |
| §3.4, p7: technique→ExploitDB | Extract techniques, retrieve descriptions with TF-IDF/Word2Vec, enrich flow dataset, second T5 training | mapper, enrichment and stage2 scripts/artifacts exist; no unified runtime or fresh training run | PARTIAL / NOT VERIFIED |
| §3.5, p7: SBERT code retrieval | sentence embeddings, cosine, threshold, ExploitDB code path | mapper and constrained code connector exist; no installed sentence-transformers/model; unit tests use fake encoder | BLOCKED for live SBERT |
| Fig. 5, p8: GUI | User-facing CVE analysis, flow and exploit mapping | Flask GUI routes exist; smoke used reference-only mode; fixture lacks default full mapping data | PARTIAL |
| §4.1, p9: CAPEC metrics | Similarity comparison; 80/20; mapping evaluation | Historical similarity/evaluation artifacts exist, not equivalent dataset/protocol | NOT COMPARABLE for direct claim |
| §4.2, pp9–10: T5/FLAN | BLEU/ROUGE; T5 vs FLAN; paper Table 5 T5 BLEU .7589, FLAN .6813 | generation scripts and historical metrics; no equivalent FLAN-T5-base run verified | PARTIAL; published values are not project results |
| §4.3, p10: CAPEC accuracy | 89/100 mappings judged correct | Local benchmark code exists; no verified independent reproduction of 89/100 | NOT REPRODUCED |
| §4.4, p11: resources | A100, 2.67 sec/20, CPU RSS ~1609 MB, GPU peak ~1773 MB | Historical CPU artifact: 5 samples mean 6.578 sec/flow, no RSS; hardware/protocol differ | NOT COMPARABLE |
| §4.5, pp11–12: human study | 20 CVEs, 3 experts; correctness 86.9%, completeness 4.3/5, clarity 4.4/5 | Blank candidate package; no expert scores/consensus | NOT IMPLEMENTED as experiment |
| Limitations, p12 | Generated steps are procedural text, not validated executable exploits; BLEU is not semantic validity | Repo simulation/allowlist keeps same separation | ALIGNED in principle; do not claim working exploit generation |

The PDF has tension: abstract/contributions mention exploit scripts/code while pp2 and 12 characterize generated procedures as textual/non-executable; §2.4 describes code retrieval. Safest project claim is code/reference retrieval research, not automatic exploit execution.

Similarity is not accuracy; BLEU/ROUGE is not correctness; simulated status is not Docker PASS. Paper values must not be attributed to this project.
