# Vuln2Action-Lab

An LLM-assisted framework for **CVE analysis, reproduction workflow generation,
and vulnerability validation in isolated Docker environments**.

This is a **university research/engineering project** (3-person team). It is a
practical, defensive-security lab framework — **not** an autonomous hacking system.

```
CVE Input
    v
CVE / CWE / CPE / CAPEC / Reference Ingestion
    v
Vulnerability Knowledge Retrieval
    v
Relevant Context
    v
Workflow Generation (rule-based baseline; optional local T5 checkpoint)
    v
Reproduction Workflow
    v
Isolated Docker Vulnerability Lab (localhost only)
    v
Validation -> SIMULATED / PASS / FAIL / ERROR
    v
Evidence Collection -> Report
```

> The design is inspired by existing vulnerability-reproduction research, but it
> does **not** claim to reproduce any specific paper completely. See
> `docs/research-paper.md`.

## Repository structure

```
Vuln2Action-Lab/
  README.md  LICENSE  .gitignore  .env.example
  requirements.txt  pyproject.toml  Makefile  docker-compose.yml
  docs/            # problem, objectives, scope, architecture, methodology, ...
  config/          # settings.yaml, models.yaml, datasets.yaml
  data/samples/    # fake sample CVEs + tracked CWE retrieval/semantic corpus
  src/vuln2action/
    domain/        # strict Pydantic contracts shared by every stage
    connectors/    # sample/catalog/lab-manifest + NVD/CWE/CAPEC adapters
    retrieval/     # backend registry, corpus loader, keyword/TF-IDF/semantic, ranker
    generation/    # provider interface + rule-based/LLM/T5 backends
    reproduction/  # planner -> guarded executor -> truthful validator
    evidence/      # typed collector and run-scoped reports
    pipeline/      # analysis + end-to-end orchestration
    cli.py         # installed `vuln2action` command
  api/             # optional FastAPI routes for CVE, analysis, reproduction, results
  labs/            # isolated Docker labs: cve-001, cve-002, cve-003
  evaluation/      # retrieval/CAPEC and generation metrics; reproduction metrics partly placeholder
  tests/           # unit + integration (pytest)
  scripts/         # run_pipeline.py, run_evaluation.py, download_data.py, ...
  results/         # generated evidence (git-ignored except .gitkeep)
  notebooks/       # exploratory experiments
```

## Current implementation status

- [x] Installable `src/vuln2action` package and CLI entry point
- [x] Validated settings, domain contracts, lab manifests, logging, filesystem utils
- [x] Generation abstraction (`GenerationProvider`: rule-based baseline; local T5
      fine-tune with CPU training + inference; opt-in OpenAI-compatible LLM API)
- [x] Retrieval backends (keyword, TF-IDF, and MITRE-enriched semantic retrieval,
      selectable from the CLI)
- [x] Reproduction planner/executor/validator boundary (simulated, localhost-only)
- [x] Simulation reports `SIMULATED`; only real lab validators may report `PASS`
- [x] One live isolated Docker lab (`cve-001`) with a vulnerable/patched
      counterfactual and a real `PASS`/`FAIL` validator
- [x] Opt-in NVD 2.0 ingestion, local snapshots, CWE/CPE/CAPEC parsers, and a
      dataset builder
- [x] Paper-reproduction dataset builder: CWE–CAPEC relations, CAPEC execution
      flows, ExploitDB metadata, CVE2CAPEC references, and deterministic
      full 114,560-CVE paper-scale stratified selection
- [x] Best-CAPEC selection with TF-IDF and Word2Vec + cosine similarity
      (87/100 top-1 on the CAPEC eval split)
- [x] Stage-1 execution-flow dataset (55,420 T8 rows; group split 41,381 / 5,736 / 8,303, seed 42)
- [x] T8 group-disjoint fixed test evaluated: BLEU 0.1640 / ROUGE-L F1 0.2808 (8,303 rows); per-group analysis in `reports/execution/t8-test-per-group-analysis.json`
- [x] Static reference PoC/exploit artifacts for 3 T8 test CVEs + synthetic localhost mini-lab (`artifacts/test-poc-demo/`, `labs/mini-lab-test-set/`); not working exploits for real CVEs
- [x] Stage-1 T5 training and BLEU/ROUGE evaluation scripts for T4 x2
- [x] Stage-2 technique -> ExploitDB description dataset
- [x] Local Flask GUI for CVE/CAPEC/reference-flow inspection and optional,
      unvalidated local T5 output
- [x] Tracked CVE→CWE retrieval benchmark with measured P@k / R@k / F1@k / MRR
- [x] CVE→CWE→CAPEC mapping (TF-IDF vs Word2Vec + cosine) with a tracked
      120-CVE benchmark and a measured, caveated comparison
- [x] Sample end-to-end CLI pipeline over fake sample CVEs
- [x] T5 GPU training run and full evaluation
- [ ] Paper-comparable generation/retrieval benchmarks and expert evaluation;
      live counterfactual labs for `cve-002`/`cve-003`

## Paper-reproduction dataset (step 1)

The reproduction track is documented in `docs/paper-reproduction.md`. It is
offline by default; snapshots are fetched only by explicit scripts.

```bash
# Paper-faithful 114,560 CVEs (current generated dataset)
python scripts/download_reproduction_data.py --source all --start-year 2002 --end-year 2023
python scripts/build_reproduction_dataset.py \
  --target-cves 114560 --seed 42 --selection-strategy stratified \
  --start-year 2002 --end-year 2023 \
  --exploit-start-year 1999 --exploit-end-year 2023
python scripts/audit_reproduction_dataset.py

# Latest-CVE alternative (archived snapshot)
python scripts/download_reproduction_data.py --source all --start-year 2002 --end-year 2026
python scripts/build_reproduction_dataset.py --target-cves 55000 --selection-strategy newest
```

The NVD 2.0 annual feeds start at 2002. The builder writes `cves.jsonl`,
catalog/relation tables, CAPEC candidates, evaluation-only CVE2CAPEC
references, ExploitDB metadata, leakage-free splits, and `stats.json` under
`data/processed/reproduction/`. Exploit source code is never downloaded or
written.

A clean clone does **not** contain that generated dataset: the tracked
`data/processed/reproduction/` directory is a 3-CVE demo fixture, with an empty
`cve2capec_reference.jsonl` and no predictions or technique map. The large
snapshots live outside Git (`data/external/` / private Kaggle datasets). Do not
read the counts below as evidence that a fresh clone can reproduce them
without running the builders and supplying the external inputs.

Primary snapshot: **114,560 CVEs** (stratified 2002-2023), 89,368 with a
CWE, 96,400 CVE-CWE pairs, 112,427 CVE2CAPEC reference rows, **14,586
ExploitDB rows** matched to selected CVEs, and 45,538 ExploitDB descriptions
from the 1999-2023 window. This matches the paper's CVE count and historical
cutoff; the 55k snapshot is preserved at `data/processed/reproduction_55k/`.

The paper-faithful snapshot is documented in `docs/paper-dataset-report-vi.md`.
The previous latest-2026 snapshot is preserved at
`data/processed/reproduction_latest/` and documented in
`docs/reproduction-dataset-report-vi.md`.

Best-CAPEC selection (step 2):

```bash
python scripts/select_capec.py --dataset data/processed/reproduction \
  --method both --scope eval --split capec_eval_100
python scripts/select_capec.py --dataset data/processed/reproduction \
  --method word2vec --scope all
```

Measured on `capec_eval_100`: Word2Vec reaches **87/100** top-1 (100% among
the 87 CVEs that have candidates), TF-IDF 86/100; candidate recall is 87/100.
See `docs/capec-selection-report-vi.md`.

Execution-flow dataset (step 3):

```bash
python scripts/build_flow_dataset.py \
  --dataset data/processed/reproduction \
  --predictions data/processed/reproduction/capec_selection/capec_predictions_word2vec_all.jsonl \
  --out data/processed/reproduction/flow_dataset
```

This produces 55,199 train/validation flows (44,107 train, 11,092 validation)
from 176 CAPECs. See `docs/flow-dataset-report-vi.md`.

T5 stage-1 training (Kaggle T4 x2):

```bash
pip install -e ".[train]"
python -m torch.distributed.run --nproc_per_node=2 scripts/train_t5.py \
  --dataset data/processed/reproduction/flow_dataset \
  --output-dir outputs/t5_stage1 \
  --model-name t5-base --target-field target_techniques \
  --max-target-length 256 --auto-resume

python scripts/evaluate_t5.py \
  --checkpoint outputs/t5_stage1/final \
  --dataset data/processed/reproduction/flow_dataset
```

Kaggle datasets are uploaded privately:

- `minhiw/vuln2action-flow-114560`
- `minhiw/vuln2action-stage2-114560`

A 20-step T5-small smoke test and a 1-epoch T5-base benchmark completed on
Kaggle T4 x2 with DDP, fp16, evaluation, and checkpoints (`notebooks/kaggle/`).
The 1-epoch benchmark finished 693 steps. Paper-style evaluation of the
10-epoch checkpoint produced BLEU 0.1640, ROUGE-1 F1 0.3553, ROUGE-2 F1
0.1982, and ROUGE-L F1 0.2831 on all 11,089 validation rows. This is far below
the paper (BLEU 0.7589) and worse than the 1-epoch checkpoint. A 1-epoch
full-flow `target` pilot also failed (BLEU 0.0665 on 1,000 rows, repetitive
output), so the issue is not merely the number of epochs. The current
`target_techniques` field has 14.2% empty flows and only 139 unique targets, and
the dataset covers 176 CAPECs versus roughly 1,024 in the paper. Further
training is deferred until the target/data coverage is fixed. See
`docs/t5-stage1-paper10-eval-vi.md`, `docs/t5-stage1-eval-vi.md`, and
`docs/kaggle-t5-training-vi.md`.

Group-disjoint fixed-test results are now available and supersede the leaked
validation number for any generalization discussion: stage-1 T8 fixed test
(8,303 rows) reached BLEU 0.1640 / ROUGE-L F1 0.2808 with only 18 unique
predictions. A subsequent target-distribution audit found 17 distinct reference
flows in that test (one per CAPEC), so the row-level unique ratio alone does not
prove severe model collapse; predictions remain concentrated for some CAPECs
and overlap with reference text is weak. Stage-2 v2 seed-46 fixed test (2,112
rows, `target_exploit_flow`, ordered extraction + W2V mapping) reached BLEU
0.1605 / ROUGE-L F1 0.2259, below the majority-reference baseline
(0.5708 / 0.6055), with 15 unique outputs for 17 references and 744/2,112
outputs missing the Exploit phase. The historical seed-43 Stage-2 test
(10,117 rows) reached BLEU 0.2817 / ROUGE-L F1 0.3711 and was also below its
own baseline. Neither is paper-comparable or a human evaluation. The
implementation row is marked COMPLETE for implementation coverage only, not
scientific quality. See `reports/execution/t8-group-split-retrain-report.md`,
`reports/execution/stage2-v2-eval-report-2026-12-25.md`,
`reports/execution/item-2-collapse-analysis.md`,
`reports/execution/stage2-numeric-evaluation-2026-12-24.md`, and
`docs/paper-deviation-report-vi.md`. GUI output is labelled
`observed generated – chưa validated`, while the frozen demo remains
`SIMULATED`/reference-only.

A local CPU resource measurement on 5 CVEs with the epoch-5 checkpoint is saved at
`data/external/t5_resource_measurement.json` (mean 6,578 s/flow, beam 2, 96 new
tokens). It is not comparable with the paper's A100 figure of 2,67 s/20 CVEs;
FLAN-T5-base training is COMPLETE on Kaggle (T8 split, 5 epochs, global step 3235, checkpoint verified; training-output dataset ready) and the eval kernel is QUEUED; no evaluated result exists yet. A separate 20-CVE rule-based analysis measurement now records process working set; it excludes T5/lab execution and is not A100-comparable. See `reports/execution/resource-measurement-20261215.md`.

The operational two-stage pipeline uses the Word2Vec/TF-IDF CAPEC selector and
the CAPEC-conditioned T5 checkpoint, so inference never receives a gold CAPEC.
Evaluation is split into an in-distribution `common_predicted` view and
independent `reference_*` views; the latter are the honest end-to-end test. On
1,000 random validation CVEs (997 with a reference flow), the hybrid achieved
BLEU 0.7508 and ROUGE-L F1 0.7919; selection was correct on 977/997 rows, and the
selection-correct stage-2 score was BLEU 0.7639 / ROUGE-L F1 0.8030. CVE-only on
the same reference targets was BLEU 0.0190, while the in-distribution
CAPEC-conditioned score remained 0.8594. Hybrid coverage is 55,199/114,560
flow-eligible rows (48.4%), so CVE-only fallback is required.
See `docs/hybrid-two-stage-vi.md`, `docs/hybrid-eval-results.json`,
`scripts/build_hybrid_eval.py`, and `scripts/summarize_hybrid_eval.py`.

Stage-2 technique -> ExploitDB mapping:

```bash
python scripts/map_techniques_exploitdb.py \
  --flow-dataset data/processed/reproduction/flow_dataset \
  --exploitdb data/processed/reproduction/exploitdb.jsonl \
  --out data/processed/reproduction/flow_dataset_stage2 --epochs 10
```

This maps unique techniques to ExploitDB descriptions using descriptions/metadata
only. The paper-aligned v2 pipeline adds ordered extraction and a TF-IDF vs
Word2Vec comparison (`scripts/compare_exploit_mappers.py`; 665 techniques ×
46,710 descriptions: W2V cosine 0.8778 vs TF-IDF 0.1307, top-1 agreement 0.90%),
builds `target_exploit_flow` and a group-disjoint seed-46 split
(`scripts/build_stage2_v2_dataset.py`; 51,299/2,009/2,112), and records a fixed
test result of BLEU 0.1605 / ROUGE-L F1 0.2259 (below majority baseline). See
`docs/stage2-exploit-mapping-report-vi.md`,
`reports/execution/stage2-mapper-comparison-2026-12-24.md`,
`reports/execution/stage2-v2-training-report-2026-12-25.md`, and
`reports/execution/stage2-v2-eval-report-2026-12-25.md`.

Local Flask GUI:

```bash
pip install -e ".[gui]"
python gui/app.py
# http://127.0.0.1:5000
```

The GUI is read-only, localhost-only, and shows CVE/CWE/CAPEC metadata, two
independent ExploitDB branches (direct CVE metadata match; precomputed semantic
candidates), and the CAPEC reference flow. Raw PoC snippets are never rendered
in HTML and no exploit code is executed. It runs in reference-only mode by
default; T5 generation is enabled only with an explicit `--checkpoint` or
`$V2A_GUI_CHECKPOINT`. See `docs/gui-report-vi.md`.

## Installation

Requires **Python 3.11+**.

```bash
python -m pip install -e ".[test]"
```

Optional (API server):

```bash
python -m pip install -e ".[api,test]"
```

Optional (Word2Vec CAPEC selection):

```bash
python -m pip install -e ".[nlp,test]"
```

Optional (T5 training/evaluation):

```bash
python -m pip install -e ".[train,test]"
```

Optional (local Flask GUI):

```bash
python -m pip install -e ".[gui,test]"
```

Copy env template (only needed for future LLM/API generation):

```bash
copy .env.example .env
```

## Running tests

```bash
pytest -v
# or
python -m pytest -v
```

GitHub Actions runs Ruff, byte-compilation, the complete test suite, CLI smoke
tests, the tracked retrieval evaluation, and package builds on Python 3.11 and
3.12 for every pull request and for pushes to `main` or `codex/**` branches.

## Running the sample pipeline

Rule-based baseline over a fake sample CVE (no network, no Docker needed):

```bash
vuln2action --sample CVE-2024-0001 --provider rule_based
```

List available sample CVEs:

```bash
vuln2action --list-samples
```

`t5` is a real local seq2seq generator (optional heavy extra):

```bash
python -m pip install -e ".[train]"
python scripts/download_data.py --source capec
python scripts/build_t5_dataset.py
python scripts/train_t5.py --allow-download --epochs 6 --batch-size 8 --max-steps 120
python scripts/run_t5.py --sample CVE-2024-0002 --checkpoint models/t5-capec-flows
```

Training data, provenance, measured losses and quality caveats are documented in
`docs/t5-training.md`. Output is textual guidance, never a validated exploit.

Evaluate the generator against the rule-based baseline (BLEU, ROUGE, phase
accuracy, repetition, leakage audit):

```bash
python scripts/run_evaluation.py --stage generation --systems rule_based,t5 \
    --save results/evaluation/generation
```

Metrics, the leakage audit and a failure analysis are in
`docs/generation-evaluation.md`. Decoding controls (n-gram blocking, repetition
penalty, length-aware beam search) and structural normalisation are documented in
`docs/generation-quality.md`; on the same 28 validation cases they cut repetition
from 0.60 to 0.007 and raise corpus BLEU to 0.1337 (rule-based: 0.0010), with all
three phases present in every output.

```bash
python scripts/run_evaluation.py --stage generation --systems t5-improved \
    --save results/evaluation/generation
```

`llm` is opt-in and requires an OpenAI-compatible endpoint configured through
`LLM_API_BASE`, `LLM_API_KEY`, and `LLM_MODEL`; the pipeline never hard-codes
any single model as mandatory.

Choose the retrieval backend explicitly (default comes from
`config/settings.yaml`):

```bash
vuln2action --sample CVE-2024-0001 --retrieval keyword
vuln2action --sample CVE-2024-0001 --retrieval tfidf
vuln2action --sample CVE-2024-0001 --retrieval semantic
```

`semantic` is the default in `config/settings.yaml`. It keeps the same
`RetrievalBackend` interface and does not require a model download or network
call.

### Real isolated lab (requires Docker)

The default run is offline and simulated. To execute the checked-in lab
validator instead:

```bash
vuln2action --sample CVE-2024-0001 --execute
```

Real execution is denied unless the invocation also has the explicit
`V2A_REAL_EXECUTION_AUTHORIZED=1` environment gate. Simulation remains the
default; setting the environment variable alone does not execute a lab.

This builds `labs/cve-001` (vulnerable + patched services, bound to
`127.0.0.1` only), runs `labs/cve-001/validation/labctl.py validate`, and
reports a real `PASS`/`FAIL`. The lab network is created automatically and the
containers are torn down afterwards. `--execute` is refused for placeholder
labs and for any target that is not localhost.

## Data snapshots (Phase 2)

Downloads are **opt-in only**; the pipeline never fetches anything by itself.
Raw snapshots land in `data/raw/` and processed records in `data/processed/`
(both git-ignored).

```bash
# One CVE, the CWE catalog, and the CAPEC catalog
python scripts/download_data.py --source nvd --cve CVE-2021-44228
python scripts/download_data.py --source cwe
python scripts/download_data.py --source capec

# Normalise snapshots into typed records
python scripts/build_dataset.py \
  --nvd data/raw/nvd \
  --cwe data/raw/cwe/cwec_latest.xml \
  --capec data/raw/capec/capec_latest.xml \
  --lab-map config/lab_map.example.json
```

- `--max-records` (default 100) caps NVD pagination; `--results-per-page` is
  limited to NVD's maximum of 2000.
- Set `NVD_API_KEY` to raise the NVD rate limit; without it the client waits
  6 seconds between requests.
- `scripts/build_dataset.py` reads local files only and writes
  `data/processed/cves.json`, `cwe.json`, and `capec.json`.
- Processed CVEs carry no `lab_id` unless a `--lab-map` entry matches. Running
  the execution pipeline for a real CVE still requires a lab manifest registered
  for that exact CVE id.

## Retrieval and evaluation (Phase 3)

Retrieval has a small corpus loader, a shared backend interface, and three
measurable backends:

- `KeywordBackend` — Dice overlap over stopword-filtered content tokens
  (dependency-free).
- `TfidfBackend` — cosine similarity over word unigram+bigram TF-IDF vectors
  with sublinear term frequency and the same stopword filtering (falls back to
  keyword only if scikit-learn is unavailable).
- `SemanticBackend` — word + character n-gram TF-IDF over CWE text enriched
  with MITRE alternate terms, related CAPEC attack-pattern names, and direct
  parent-weakness definitions. It also splits CamelCase product names such as
  `ShellShock`. This is **knowledge-graph semantic enrichment**, not a neural
  embedding model; neural embeddings remain an explicit stub.
- All backends drop zero-score documents instead of padding results.
- TF-IDF and semantic retrieval repeat the CWE/CAPEC name ahead of the body as
  a simple field boost.
- `build_contexts_for_cve` merges record-known CWEs (score 1.0), backend hits,
  and reference metadata, then deduplicates by source and keeps top-k.

The tracked file `data/samples/cwe_semantic_context.json` contains the small
seed-context subset so CI and offline runs do not need the raw MITRE snapshots.
It is generated from MITRE CWE/CAPEC metadata only; NVD relevance labels are
never used as retrieval features. When `data/raw/cwe/cwec_latest.xml` and
`data/raw/capec/capec_latest.xml` are present, the full catalog is enriched
automatically. Regenerate the tracked subset after updating the snapshots with:

```bash
python scripts/build_retrieval_context.py
```

Pipeline corpus selection is automatic: processed `data/processed/cwe.json` +
`capec.json` when present, otherwise the tracked seed corpus
`data/samples/knowledge_corpus.json` (31 CWE documents). The evaluation harness
defaults to the tracked seed corpus so runs are reproducible; pass `--corpus`
to evaluate the full processed catalog.

The tracked benchmark (`evaluation/datasets/retrieval_benchmark.json`) contains
9 real CVEs. The query is the NVD description; the relevance labels are the CWE
ids assigned by NVD. Only CWE relevance is scored: NVD does not assign CAPEC
ids, so CAPEC documents are available to the pipeline but are not labelled
targets. Run all three backends with P@k / R@k / F1@k / MRR / MRR@k:

```bash
python scripts/run_evaluation.py --stage retrieval
```

Measured on the tracked 31-document corpus with `k=3` (re-run to reproduce;
values change only if the corpus, labels, or code change). Precision/recall/F1
use the top-k cutoff; `MRR` uses the full ranking and `MRR@3` is the cutoff
variant. Zero-score documents are excluded, and P@k divides by `k`:

| Backend | P@3 | R@3 | F1@3 | MRR | MRR@3 |
| --- | --- | --- | --- | --- | --- |
| keyword | 0.185 | 0.417 | 0.243 | 0.525 | 0.481 |
| tfidf | 0.222 | 0.611 | 0.322 | 0.611 | 0.593 |
| semantic | 0.296 | 0.750 | 0.410 | 0.792 | 0.778 |

Semantic enrichment fixes several vocabulary-gap cases without changing the
benchmark labels: Drupal (`CWE-20`) moves from outside the top-3 to rank 1,
Log4Shell retrieves `CWE-20` at rank 2, and the Struts exception-handling case
moves to rank 2. Shellshock (`CWE-78`) is still outside the top-3: its NVD
description talks about environment variables and shell behaviour, while the
CWE entry is framed as OS command injection. That remaining case is the
measured motivation for a later neural-embedding experiment (still not
implemented). On the full local 969-CWE catalog at `k=10`, semantic also beats
TF-IDF (P 0.044 vs 0.033, R 0.333 vs 0.278, F1 0.077 vs 0.059, MRR 0.215 vs
0.192), though all absolute scores are low because the corpus is much larger.

Evaluate against the full locally built CWE catalog (requires Phase 2 data) and
save JSON + Markdown reports:

```bash
python scripts/run_evaluation.py --stage retrieval \
  --corpus data/processed/cwe.json --k 10 \
  --save results/evaluation/retrieval
```

The benchmark labels come from NVD; no score is hard-coded. If a label is
missing from the chosen corpus, the report shows how many cases are fully
covered instead of silently inflating recall.

## CVE → CAPEC mapping (Phase 3b)

`src/vuln2action/retrieval/capec.py` implements the paper's first stage: expand
a CVE's CWE list into CAPEC candidates through the MITRE taxonomy, then rank
those candidates against the CVE description with **TF-IDF + cosine** (baseline)
and **Word2Vec + cosine**. Both methods see the identical candidate pool, ties
break by CAPEC id, and a query with no shared vocabulary returns *no* ranking
instead of an arbitrary pick.

The CAPEC catalog is an opt-in download (`data/raw/`, git-ignored):

```bash
python scripts/download_data.py --source capec
python scripts/build_capec_benchmark.py --download --year 2021 --size 120
python scripts/run_evaluation.py --stage capec --save results/evaluation
```

`analyze_cve()` now attaches the mapping (`AnalysisOutcome.capec`); when the
catalog or the optional `gensim` is missing it returns `capec=None` plus a
`capec_note` explaining why, so offline runs and CI never break.

Word2Vec needs the optional extra:

```bash
python -m pip install -e ".[nlp]"   # gensim
# Optional SBERT exploit-description mapping:
python -m pip install -e ".[sbert]"
```

### Benchmark

`evaluation/datasets/capec_benchmark.json` holds **120 real CVEs** (unique ids)
built by `scripts/build_capec_benchmark.py` from two independent downloads:

- **queries**: verbatim NVD descriptions (`nvdcve-2.0-2021.json.gz`);
- **labels**: `Galeax/CVE2CAPEC` `database/CVE-2021.jsonl.gz` (commit recorded
  in the file), the same reference the paper cites for its 89/100 accuracy.

No label was written or edited by hand. Cases lacking a label, a CWE, or any
candidate are dropped and counted in `sample_stats`.

### Important caveat (measured, not assumed)

Galeax builds each CVE's CAPEC set by expanding its CWEs, so **the label set is
exactly the CWE→CAPEC closure**. Verified over all 18,540 joinable CVE-2021
records: the published set matched the closure 100% of the time (a unit test
re-checks this on the tracked file). A "is the prediction inside the label set?"
metric is therefore close to free for any method ranking those same candidates —
it measures candidate expansion, not ranking quality. We report it for
comparability and never as an achievement claim.

The harness also reports **discriminative** metrics that do not use the Galeax
label: graded relevance from the CVE's own NVD CWEs (a CAPEC is relevant when it
is related to more of them), then NDCG, Top-1 CWE coverage, Top-1-matches-best
and R@5. Cases where every method ranks (the *common subset*) are aggregated
separately, because TF-IDF legitimately returns empty rankings on zero-overlap
text while Word2Vec always emits a weak score — comparing raw totals would
reward the method that always answers.

Measured with the commands above (re-run to reproduce; nothing hard-coded):

| Method | Top-1 (label) | NDCG* | Top-1 CWE cov. | Best-cand | R@5 | MRR | Empty |
| --- | --- | --- | --- | --- | --- | --- | --- |
| tfidf (120 cases) | 0.9417 | 0.8244* | 0.9609 | 0.9826 | 0.9583 | 0.9500 | 5 |
| word2vec (120 cases) | 0.9833 | 0.8901* | 0.9667 | 0.9917 | 0.9917 | 0.9884 | 0 |
| tfidf (115 common) | 0.9826 | 0.8244* | 0.9609 | 0.9826 | 1.0000 | 0.9913 | 0 |
| word2vec (115 common) | 0.9826 | 0.8901* | 0.9652 | 0.9913 | 0.9913 | 0.9879 | 0 |

\* **NDCG is computed on only 2 of the 120 cases** (the rest have a single CWE, so
every candidate gets the same graded gain and NDCG is undefined). Treat those
NDCG values as anecdotal, not as evidence that Word2Vec ranks better. The report
records `ndcg_base_cases` and `ndcg_is_representative` so the base cannot be
mistaken for the full set.

Reading it honestly: on the common subset both methods tie on the membership
metric (0.9826), so **that metric does not separate them**. The `top1_cwe_coverage`
and `best-cand` columns are near-saturated for the reason above, and the NDCG
difference rests on 2 cases. These are 120-case numbers on a small CPU-trained
model — not a reproduction of the paper's 89/100 or its 0.84/0.94 similarity
scores. For a comparison the labels cannot flatter, see the independent
evaluation set below.

## Independent CVE → CAPEC evaluation (P0.3)

The 120-CVE benchmark above cannot falsify anything: its labels are the very
CWE→CAPEC closure used to build the candidates, and its `top1_cwe_coverage`
grading is derived from the same CWEs. `evaluation/datasets/capec_independent.json`
is a small, deliberately independent set built by
`scripts/build_capec_independent.py`:

- **Labels:** MITRE CAPEC `Example_Instances` sentences that *name a CVE*
  ("… See also: CVE-1999-0906"). MITRE analysts wrote these to describe the
  attack pattern a real incident exhibits; they are not computed from CWE maps.
  Each label keeps its verbatim evidence text (`label_evidence`) so a reviewer
  can accept or reject it.
- **Queries:** real NVD 2.0 descriptions.
- **Candidates:** the same CWE→CAPEC expansion as the main benchmark. CWEs come
  from NVD, or from the CWE catalog's `Observed_Examples` when NVD has none
  (recorded per case in `cwe_source`).

```bash
python scripts/build_capec_independent.py          # reads cached NVD data
python scripts/run_evaluation.py --stage capec-independent --save results/evaluation
```

Measured on 21 evaluable cases (`--stage capec-independent`):

| Method | Split | Top-1 | R@5 | MRR | Empty | n |
| --- | --- | --- | --- | --- | --- | --- |
| tfidf | all | 0.3333 | 0.5714 | 0.4444 | 0 | 21 |
| tfidf | reachable | 0.5833 | 1.0000 | 0.7778 | 0 | 12 |
| word2vec | all | 0.1905 | 0.4762 | 0.3171 | 0 | 21 |
| word2vec | reachable | 0.3333 | 0.8333 | 0.5549 | 0 | 12 |

**The conclusion reverses.** On labels that are not derived from the CWE map,
TF-IDF beats Word2Vec (Top-1 0.33 vs 0.19 over all cases; 0.58 vs 0.33 on cases
where the label is reachable). Label coverage is only **12/21 = 0.571**: in 9
cases the MITRE-written label is not in the CWE-derived candidate pool at all, so
no ranking method could have found it. That coverage ceiling, not the ranker, is
the dominant failure mode of this architecture. Details and failure analysis are
in `docs/analysis.md`.



## ExploitDB integration (metadata only)

Ingest the official `files_exploits.csv` metadata and build both mapping
branches (no exploit source code is downloaded or executed):

```bash
# after files_exploits.csv has been provisioned locally (this command is offline)
python scripts/build_exploitdb_mappings.py
# -> data/external/exploitdb/{metadata.jsonl,manifest.json}
# -> data/processed/exploitdb_mapping/{direct_cve_edb.jsonl,
#      technique_edb_word2vec.jsonl,mapping_manifest.json}
```

- **Direct CVE match** (`DIRECT_CVE_EDB`, exact `CVE-YYYY-NNNN` in `codes`).
  In this snapshot 30,252/46,710 rows carry a CVE id; 13/129 benchmark CVEs
  (8/9 retrieval-benchmark CVEs) have an exact match. `CVE-2022-22965` has none.
- **Word2Vec semantic candidates** (`TECHNIQUE_EDB_SEMANTIC`, cosine similarity)
  are loaded from a precomputed mapping; GUI/API do not load model weights or run
  inference per request. The existing mapping was built with CAPEC technique texts
  included in the Word2Vec training corpus (transductive). Model weights were not
  retained, so model SHA-256 and independent inference reproduction are unavailable.
  The `0.35` threshold is provisional and uncalibrated: observed candidates score
  0.699 to 0.976, so it filters none in this snapshot. These are semantic neighbors,
  not CVE-to-exploit ground truth.

The build command refuses to overwrite existing output files; `--force` is an
explicit overwrite option. It does not download the CSV or any exploit source.
The GUI shows the two branches in separate sections and labels each badge from
the branch status (for example `MATCHED`, `NO_MATCH`, `METADATA_UNAVAILABLE`,
`CAPEC_UNAVAILABLE`, `MODEL_UNAVAILABLE`, `DATA_ERROR`); it never shows a
match/candidate label when that branch has no result. Neither branch asserts
that an exploit works or is compatible. `data/external/**` and
`data/processed/**` are git-ignored, so a clean checkout shows
`METADATA_UNAVAILABLE` / `MODEL_UNAVAILABLE` until the command above is run.

## Configuration

- `config/settings.yaml` — pipeline defaults (provider, retrieval backend/top-k, lab network, timeouts)
- `config/models.yaml` — generation provider configs (rule-based params, LLM API, T5 checkpoint)
- `config/datasets.yaml` — dataset paths (no auto-download; see `scripts/download_data.py`)

Load via:

```python
from vuln2action.config import load_settings

settings = load_settings()
```

## Security / safety scope

- Operates **only** against intentionally vulnerable, isolated Docker labs
  (`labs/`, localhost / `vuln2action-lab-net`).
- The executor **refuses** non-local targets (see `src/vuln2action/reproduction/executor.py`).
- Simulated plans can never produce a `PASS` verdict.
- A real `PASS` can only come from a checked-in lab validator, and `labs/cve-001`
  requires *both* the vulnerable and the patched counterfactual to hold.
- No real exploit code is shipped. Sample CVEs under `data/samples/` are fake;
  the retrieval corpus there is public MITRE CWE metadata.
- Never commit secrets: `.env` is git-ignored; use `.env.example` as a template.
- Do not point the framework at real-world systems. Ever.


## Evidence sprint (2026-12-15)

Latest phase results and follow-up commands are recorded in `reports/execution/evidence-sprint-report.md`. The local weak-label SBERT retrieval benchmark ran on 2026-12-25: test 5,392 CVEs, TF-IDF MRR .7407 > SBERT .6886 > Word2Vec .1021 (metadata descriptions only, weak ExploitDB CVE-code labels, not paper protocol; see `reports/execution/sbert-retrieval-benchmark.md`). Full data audit remains blocked by absent local sources; FLAN-T5-base training is complete and its eval kernel is queued, with no evaluated result yet; human evaluation is NOT EVALUATED (N=0); local rule-based resource measurements are NOT COMPARABLE to A100. The current implementation-only rubric is 52.3/100 (57.5/110); it is not scientific reproduction percentage.
