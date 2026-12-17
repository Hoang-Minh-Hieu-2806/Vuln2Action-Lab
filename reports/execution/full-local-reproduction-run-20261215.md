# Full local reproduction run — 2026-12-15

This report records the work actually executed in the current checkout. It
does not claim reproduction of the paper's A100/50-epoch protocol or its human
evaluation scores.

## Dataset

The paper-cutoff builder was run with:

```text
python scripts/build_reproduction_dataset.py \
  --target-cves 114560 --start-year 2002 --end-year 2023 \
  --exploit-start-year 1999 --exploit-end-year 2023
```

`scripts/audit_reproduction_dataset.py` returned `ok: true` with:

| Item | Current local result |
|---|---:|
| Selected CVEs | 114,560 |
| CVEs with CWE | 89,368 |
| CVE-CWE rows | 96,400 |
| CWE-CAPEC catalog pairs | 1,212 |
| CAPEC records | 615 |
| CVE2CAPEC reference rows | 112,427 |
| ExploitDB metadata rows | 45,538 |
| Train / validation / CAPEC eval / human eval | 91,552 / 22,888 / 100 / 20 |

The audit reports 6,765 deprecated NVD CWE labels absent from the current MITRE
catalog. They remain represented in the CVE-CWE table but cannot produce catalog
CAPEC candidates.

## CAPEC selection

Full-corpus Word2Vec predictions were generated with `scripts/select_capec.py`.
On the frozen 100-case evaluation split:

| Method | Top-1 label | Answered accuracy | Candidate recall |
|---|---:|---:|---:|
| TF-IDF | 84/100 | 95.45% | 87.00% |
| Word2Vec | 86/100 | 97.73% | 87.00% |

These labels are CVE2CAPEC/CWE-derived and are therefore reported as the
paper-compatible, circular benchmark; they are not independent accuracy.

## Full flow and SBERT stage 2

Stage 1 flow dataset:

```text
data/processed/reproduction/flow_dataset/
```

It contains 55,199 rows (44,107 train, 11,092 validation), 175 unique CAPEC
patterns, and 47,521 rows with all three phases.

SBERT mapping over 655 techniques and all 45,538 ExploitDB descriptions produced:

```text
data/processed/reproduction/flow_dataset_stage2_sbert_full/
```

The mean cosine score was 0.4960. Code retrieval was opt-in/read-only in a
separate smoke artifact; retrieved text was never executed.

## CPU development training artifacts

These are development runs on `t5-small`, 100 optimization steps, not paper
results:

- Stage 1 checkpoint: `data/external/t5_stage1_full_cpu_100steps_v3/final`
- Stage 1 evaluation (100 validation rows): corpus BLEU 0.000805, ROUGE-L F1 0.0817
- Stage 2 checkpoint: `data/external/t5_stage2_full_cpu_100steps/final`
- Stage 2 evaluation (100 validation rows): corpus BLEU 0.002927, ROUGE-L F1 0.0827

The training script now supports `--no-eval-during-training` so long CPU runs
can save a checkpoint without automatically evaluating all 11,092 validation
rows.

## Verification

```text
372 tests passed, 6 skipped
Ruff check: pass
Ruff format: pass
compileall: pass
git diff --check: pass
```

Remaining non-local requirements are the paper's 50-epoch/A100 comparable run,
an independent SBERT precision/recall set with sufficient ExploitDB-linked
labels, and actual scores from three human reviewers.

The current environment was checked before closing this run: `nvidia-smi` is
not installed and PyTorch reports `cuda_available=False`, `device_count=0`.
Therefore no A100-equivalent result is claimed.
