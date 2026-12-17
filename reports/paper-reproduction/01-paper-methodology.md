# Paper methodology matrix

Audit date: 2026-12-17 (Asia/Saigon). Repository SHA: `73cc7e6fd26a8173082ce1390f9d3850d9853f73`. Phase E0; no experiments executed.

## Source and interpretation

The full supplied PDF is identified and hashed in report 00; publisher identity independently matches. Citations use its printed/PDF pages. Page 12 says data are available on request. No immutable author dataset, original training code/revision or supplement was established in this discovery. Reference 55 links CVE2CAPEC, not proof that its current snapshot is the authors' corpus. NOT_SPECIFIED denotes an insufficiently specified exact experiment; repository defaults must not fill those gaps as purported paper facts.

| ID | Paper location | Described method / reported parameter | Implementation requirement / unknown |
|---|---|---|---|
| P01 | p5 section 2.1; Fig3 | CVE/NVD, CWE, CAPEC, ExploitDB. Reports 114,560 CVEs, 915 CWEs, 1,024 CAPECs, 28,831 CVE-CWE and 46,575 CWE-CAPEC relationships; exploits 1999-2023. | Versioned raw snapshots and measured counts; exact retrieval/snapshot/filter definitions NOT_SPECIFIED. Do not force counts by arbitrary sampling. |
| P02 | pp4-5 section 2 | Missing CWE associations can be inferred through similarity. | Separate inferred from observed edges; exact missing-label protocol/cutoff NOT_SPECIFIED. |
| P03 | pp5-6 section 2.1 | Tuple per CVE-CWE pair, related CAPEC candidate pool and selection. | Preserve pair identity/provenance; audit any union-by-CVE reduction. |
| P04 | p6 Algorithm1/Table2; p9 Table3 | TF-IDF and Word2Vec vectors, cosine, best candidate. | Both algorithms; W2V corpus/dimensions/pooling/OOV/seed, exact TF-IDF and tokenizer settings NOT_SPECIFIED. Similarity is not accuracy. |
| P05 | pp6-7 | Stratified 100 CVE-CAPEC mappings, two independent researchers; preconditions, steps, impact; disagreement discussion. | Frozen sample, independent annotations then consensus; membership metric cannot replace review. |
| P06 | p7 section 2.2 | Explore, Experiment, Exploit phases, ordered steps and techniques. | Preserve phase/order/text/missingness; CAPEC targets are weak supervision. |
| P07 | p7 sections 2.2-2.3; p9 Algorithm2 | T5 learns flows from NVD vulnerability descriptions with minimal normalization. | Pin input/target protocol; exact T5 size/revision/tokenizer NOT_SPECIFIED. CAPEC-conditioned input is a declared variant. |
| P08 | p7 section 3; p9 Algorithm2; p10 Fig7 prose | LR 5e-5, AdamW, cross-entropy, 50 epochs; A100 and statement of 32 GB RAM. | Batch, lengths, seed, schedule, optimizer details and host-vs-GPU RAM interpretation NOT_SPECIFIED. |
| P09 | p7 section 2.3 | Match each technique to nearest ExploitDB description; compare TF-IDF/W2V; replace technique text. | Step provenance, lexical/semantic distinction and unsupported state; cutoffs/version filtering NOT_SPECIFIED. |
| P10 | p5 Fig3; p7 section 2.3 | Construct exploit-enriched dataset. | Immutable lineage, unmatched behavior; exact serialization/truncation NOT_SPECIFIED. |
| P11 | p7 section 2.4; Fig3 | Retrain T5 on enriched dataset to produce attack steps. | Stage-2 parent/input contract; warm-start vs fresh base and two-model sequential online use ambiguous. |
| P12 | p7 section 2.4 | SBERT description retrieval; CSV file path resolves code from GitLab. | Pin embedding model/corpus; exact SBERT revision/cutoff NOT_SPECIFIED. Retrieval is not verification. |
| P13 | p7 section 2.5; p8 figures | Flask/HTML/Bootstrap/JS GUI for CVE, flows and mapped artifacts. | Trace actual provider/source; UI accessibility implementation is an engineering choice. |
| P14 | p7 section 3 | 80/20 train/validation. | Recover actual members if possible; group/duplicate control and extra frozen test are proposed improvements, not paper facts. |
| P15 | pp9-10 Algorithm2/Table5 | BLEU, ROUGE; algorithm averages case BLEU. | Pin tokenization/smoothing/aggregation/package versions, NOT_SPECIFIED in sufficient detail. Match task before comparing. |
| P16 | p9 Tables3-4 | TF-IDF/W2V similarities and attack-step BLEU comparisons. | Separate mapping/generation ablations; winner/value conflict recorded below. |
| P17 | p10 Table5 | T5 vs FLAN-T5 BASE; BLEU .7589 vs .6813. | Matched task/data/decoding/metrics; exact T5 variant and revisions NOT_SPECIFIED. |
| P18 | p10 CAPEC evaluation | 100 CVEs across years/products/severity; 89/100 predictions in reference-55 allowed sets. | Separate membership from independent relevance; original 100 IDs/labels unavailable. |
| P19 | p11 resource evaluation | 20 CVEs/A100; mean 2.67 s, range .84-4.96; CPU resident 1609 MB, average GPU peak 1773 MB, range 1736-1816. | Match timing/memory scope and warmup; detailed methodology NOT_SPECIFIED. |
| P20 | pp11-12 Table6 | 20 CVEs, 3 experts (1 industry, 2 academia), step correctness and 1-5 completeness/clarity, discussion/averages. | Actual independent forms/rubric/consensus; reported correctness 86.9%, completeness 4.3/5, clarity 4.4/5. |
| P21 | p12 availability; p13 references | Data on request; references include CVE2CAPEC. | Authenticate author snapshots/config/code/permissions; links alone insufficient. |
| P22 | p2 scope; p9 section 3; p12 limitations | Detailed scope: textual procedural abstractions/reference artifacts; sandbox outside evaluated scope. | Separate generated text, retrieved artifact, schema validity and real observations; Docker is extension. |

## Ambiguities requiring a recorded decision

**A01 data window:** p5 mentions CVEs with 2023 in their identifier, while counts and other sections cover multiple years. The p2 exploit-scarcity statistic uses 2010-May 2025; that is not automatically a training cutoff. Recover author definition or publish separately named 2023-only and historical-window variants. Repository 2002-2023 stratified sampling to 114,560 is a design choice, not established equivalence.

**A02 tuple granularity:** current common candidate/flow paths reduce to one CAPEC per CVE; paper describes CVE-CWE pairs. Preserve pair IDs and define reduction before training.

**A03 models:** T5 family but not exact size/revision; FLAN-T5 BASE is named. Proposed t5-base is an explicit alternative until confirmed. t5-small is not interchangeable. Decide parent/warm-start and Stage-2 input.

**A04 topology:** Figure3 joins generation, mapping, dataset construction and retraining, but does not establish two sequential model calls per query. The requested Stage1 -> mapper -> Stage2 runtime requires an explicit new conditioning contract and may be a methodological extension.

**A05 metric conflicts:** Table4 p9 assigns BLEU .75 to TF-IDF and .72 to W2V; p11 prose attributes best .75 to W2V. p10 prose calls Algorithm2 TF-IDF although pseudocode says W2V. Preserve both statements; do not select a winner to match local results.

**A06 executable-output conflict:** p3 contribution text claims scripts/automatic reproduction, conflicting with p2/p12 non-executable scope and absence of sandbox evaluation. Do not repeat the stronger claim as demonstrated fact. Retrieved references can supply weak labels without execution.

**A07 human aggregation:** prose P=.87, R=.82, F1=.83 is not transparently convertible from Table6 completeness/clarity scales. Keep measures distinct; do not infer an undocumented formula.

**A08 reproducibility:** snapshot versions, licenses, original labels/case IDs, duplicate policy, randomness, checkpoints, exact metric signatures remain unknown. Contact/recovery is an approval gate, not license to invent settings.

## Paper values are not repository results

Table3 similarities: TF-IDF .65/.65, W2V .84/.94 for its two mapping tasks. Table5 T5 ROUGE F1: R1 .8126, R2 .7762, RL .7950; FLAN R1 .7505, R2 .7154, RL .7378. These are paper-reported values. Dataset/task/protocol differences preclude claiming local numeric reproduction. Table2 example similarities .5294/.9124 are examples, not empirical accuracy.

Methodology was extracted from the supplied full paper, not publisher marketing/abstract. Primary identity: [publisher](https://www.sciencedirect.com/science/article/pii/S2214212626000505). The 13-page local document and its hash are the audit source of record.
