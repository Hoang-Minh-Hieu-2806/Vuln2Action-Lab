# Pre-defense baseline audit

Audit date: 2026-12-14 (Asia/Saigon)
Repository: `Vuln2Action-Lab`
Paper source: supplied PDF `../Bài báo để làm dựa trên.pdf`, 13 pages, 9,156,030 bytes. The supplied PDF is the source of method and reported-paper results; repository documentation is secondary evidence.

## Repository state at baseline

- Working directory: `Vuln2Action-Lab`.
- Branch: `main`.
- HEAD: `1d11abb13d32f4574d1ff1b006b16397c1fbdfe4` (`fix: preserve existing Kaggle resume artifacts`).
- `origin/main` was at the same SHA at the last fetch/pull in this conversation; this phase did not perform another remote action.
- Working tree: one pre-existing user-owned untracked file, `docs/paper-progress-assessment-vi.md`. It is preserved and has not been opened or changed.
- Local `dev` is stale relative to `origin/dev`; remote feature branches have no commits beyond `main` as previously verified. No branch switching, merge, commit, or push is part of this pre-defense task.
- No tracked changes were present at baseline.

## Existing audit and evaluation evidence

Read at baseline: `reports/execution/paper-alignment-matrix.md`, `paper-alignment-roadmap.md`, `final-comprehensive-audit.md`, `final-test-results-2026-12-14.md`, `docs/paper-deviation-report-vi.md`, and `docs/human-evaluation/{README.md,protocol.md,cases.json,reviewer-form.md,sampling-and-data-format.md}`.

This dated baseline audit records **46.6/100 implementation coverage under the matrix version it inspected**, not scientific reproduction. The later 2026-12-14 matrix snapshot records 52.5/110 = 47.7/100 after its scoring correction; the current matrix retains 52.5/110 = 47.7/100. This report cites local group-test T8 BLEU 0.2581, ROUGE-L F1 0.2808 and 18 unique predictions across 8,303 rows; paper Table 5 reports T5 BLEU 0.7589. These are not protocol-equivalent. Older validation has documented target overlap and is not generalization evidence. The December 14 test report records 363 passed and 6 skipped plus lint/compile/smokes, but references an earlier repository SHA. Treat it as historical execution evidence, not a test run at this baseline.

The current checkout contains a 3-CVE fixture in `data/processed/reproduction`, local T8 source data in `data/external/t8_dataset` (about 459 MB across the listed JSONL files), and stored evaluation directories under `data/external`. Those external paths are local artifacts and do not establish a clean rebuild from versioned inputs.

A local T5 checkpoint is present at `data/external/stage1_ttalgies/t5_stage1_paper_target_fp32/checkpoint-3465`; `model.safetensors` is 891,644,712 bytes and `trainer_state.json` records epoch 5. This proves files and metadata exist, not that inference works. The machine reported about 3.3 GB free physical memory at inspection, so loading this checkpoint for CPU decoding could be resource-sensitive. No model load or inference was performed in Phase 0.

A candidate package exists at `artifacts/human-eval/candidate-rule-based-20261201/` with cases, manifest, provenance, reference material, reviewer packet, and scores file. Its name and files do not establish genuine generated-model outputs or reviewer completion; those must be inspected before reuse. The existing human-evaluation documentation says scores are not a completed 3-reviewer consensus.

## Paper facts relevant to this audit

From the supplied PDF:

- Dataset and cutoff: §2.1, p.5 describes CVEs indexed through 2023 and ExploitDB records from 1999–2023; it reports 114,560 CVEs, 28,831 CVE-CWE pairs, 46,575 CWE-CAPEC pairs, 915 CWE entries, and 1,024 CAPEC patterns.
- CAPEC mapping: §2.2, pp.4,6,9–10 describes TF-IDF/Word2Vec, cosine ranking, and manual review of 100 CVE-CAPEC mappings. The example similarities are similarity values, not accuracy.
- Generation and retrieval: §§2.3–2.5, pp.5–8 describe Explore/Experiment/Exploit text generation, technique-to-ExploitDB mapping, SBERT cosine retrieval, code-path resolution, and a Flask interface. The paper also says on p.2 and in limitations on p.12 that workflows are textual abstractions and not validated executable exploits; retrieved references do not imply successful execution.
- Evaluation: Table 5, p.10 reports T5 BLEU 0.7589 and FLAN-T5 BLEU 0.6813. Table 6, p.12 reports 86.9% correctness, 4.3/5 completeness and 4.4/5 clarity from 20 CVEs and 3 experts. Resource results on p.11 use an A100 and are not comparable to a local CPU run.

## Initial context and provenance findings (inspection only)

| Field | Training evidence | Current inference path | Baseline conclusion |
|---|---|---|---|
| CVE description | `scripts/train_t5.py` defaults to `--include-capec=False`, `source_prefix=""`; preprocessing passes the dataset `input` text | `build_model_input()` includes description | Description is present on both sides, but serialization differs |
| CWE | Not added by default preprocessing | `build_model_input()` appends `Weaknesses`; GUI constructs `CveRecord.cwe=[selected_capec_id]` | GUI conflates CAPEC ID with CWE; fix is indicated |
| CAPEC/context | Not added by default preprocessing | T5 input builder can append `Candidate attack patterns` from retrieved contexts; API pipeline builds and passes contexts | Inference may add fields absent from this checkpoint's evidenced training input |
| GUI context | Not applicable | GUI calls `generate_flow(t5_cve, [])` | Contexts are discarded in GUI, and selected CAPEC is mislabeled CWE |
| Tokenization | Training uses the tokenizer loaded with the training model and max lengths from CLI | Inference uses `AutoTokenizer.from_pretrained(checkpoint)` and generation config | Shared checkpoint tokenizer appears intended; exact run linkage still needs evidence |

The current `checkpoint-3465` trainer state alone does not prove its exact dataset/config. Training scripts, notebooks, and run manifests must be traced before changing the prompt. Do not assume a mismatch is fixed by adding more context: make inference match the verified checkpoint training protocol and preserve retrieval provenance separately.

## Existing tests and demo artifacts

- Unit/integration test sources exist under `tests/`; the prior test result report is historical and predates the current merged HEAD.
- `artifacts/demo` contains frozen demo evidence. Do not overwrite it; check its verifier and distinguish frozen `SIMULATED` status from any new local smoke execution.
- Docker, lab execution, PoC execution, Kaggle, training, downloads, and model inference were **NOT RUN** during Phase 0.
- No tests were run during Phase 0.

## Phase plan and files to inspect/update

1. **Item 1 — input/context/provenance:** inspect exact checkpoint training run and all callers; fix verified GUI/CWE/context serialization defects; expose checkpoint provenance without leaking absolute local paths; add targeted tests. Expected deliverables: `reports/execution/item-1-context-provenance-audit.md`, `reports/execution/item-1-checkpoint-provenance.json`, and tests in the existing generation/API/GUI test modules.
2. **Item 2 — collapse analysis:** inspect local dataset schemas and existing prediction manifests; compute target/prediction diversity without rewriting source artifacts; only then consider a small, bounded decoding comparison if dependencies, memory and checkpoint provenance permit. Expected deliverables: three Item 2 reports plus new run-specific CSV/JSON outputs.
3. **Item 3 — reviewer pilot:** inspect candidate package content and provenance first; generate a new reviewer package with separate generated/reference fields, no synthetic scores, and a unique run directory. Deliverables under `reports/human-evaluation/`.
4. **Phase 4 — demo/readiness:** run only feasible non-Docker checks requested by the task, record exact commands and outcomes, update the alignment/deviation/limitations docs and create `reports/execution/pre-defense-final-report.md`.
5. **Post-defense:** write the dependency/resource roadmap only; do not start GPU training, full SBERT benchmarking, or full 20×3 human evaluation.

### Phase 0 completion gate

Phase 0 is complete: repository state, prior evidence, source-of-truth paper, key local assets, known evidence gaps, and ordered plan have been recorded. No code or existing result artifact was changed. The only new file from this phase is this baseline report; the pre-existing user-owned untracked file remains untouched.
