# Local rule-based resource measurement

> **Audit update 2026-12-25:** `resource-measurement-20261215-v2.json` recorded pilot input hash `f08c82af…`, which does not match the committed `pilot-dataset.csv` (LF-normalized SHA-256 `2f092cf4…`); `scripts/measure_resources.py` was later updated to expect `2f092cf4…` without regenerating the artifact. The older table below is kept as a historical artifact, not byte-reproducible against the current input. A rerun with the verified input produced `reports/execution/resource-measurement-20261225.json`: 60 calls, per-CVE latency min 738.214 ms / mean 800.075 ms / max 1,504.227 ms, process working set min 186.738 MiB / mean 213.950 MiB / max 242.645 MiB (per-repeat mean latency 814.704 / 798.492 / 787.029 ms; available RAM before 3.521 GiB). Status remains **NOT COMPARABLE** to the paper's A100 figures.

Status: **MEASURED LOCALLY; PARTIAL relative to paper §3.5**.

Command: `python scripts/measure_resources.py --repeats 3 --out reports/execution/resource-measurement-20261215-v2.json`.

The command analyzed 20 real CVE descriptions from the existing human-review pilot three times each (60 calls). It ran `analyze_cve` with `rule_based`, keyword retrieval and the local CAPEC TF-IDF mapping. It did not load a T5 checkpoint, perform inference, run Docker, execute a lab, or execute PoC content. The first call included cold-start CAPEC parsing; no warm-up was removed from the reported distribution.

## Measured output

| Measure | Min | Mean | Max | Samples |
|---|---:|---:|---:|---:|
| Per-CVE latency | 0.298 ms | 30.950 ms | 1,777.301 ms | 60 |
| Process working set | 122.609 MiB | 123.405 MiB | 124.074 MiB | 60 |

Mean latency by repeat: 90.652 ms (repeat 1), 1.110 ms (repeat 2), 1.089 ms (repeat 3). The cold first call dominates the maximum and repeat-1 mean; it includes loading/indexing the CAPEC snapshot.

## Environment and inputs

- Windows 11, AMD64, Intel64 Family 6 Model 154 Stepping 4.
- Python 3.13.2; system RAM 16,869,240,832 bytes total.
- Available RAM before the measured run: 2,524,352,512 bytes (2.351 GiB); after: 2,480,168,960 bytes.
- Pilot input: `reports/human-evaluation/pilot-dataset.csv`, 20 unique CVEs, SHA-256 `f08c82af7617dce5fa4b765a646be0445b563a49996d064830790b2aa279ffff`.
- Local CAPEC snapshot: `data/raw/capec/capec_latest.xml`, SHA-256 `70279a2dff0cb0ad79e546adb07828335a704ad5210e047e09e986172fc9e34d`.
- Full per-request timings and working-set snapshots: [`resource-measurement-20261215-v2.json`](resource-measurement-20261215-v2.json) (historical; input hash mismatch) and the verified-input rerun [`resource-measurement-20261225.json`](resource-measurement-20261225.json).

## Interpretation and limits

This is a local CPU retrieval-and-rule-generation measurement on a review sample selected using T5 sentence-BLEU within CAPEC, so sample selection is biased. It excludes planner, executor, validator, lab startup, and any T5 inference; it is not the full end-to-end vulnerability reproduction flow. Process working-set snapshots are not isolated allocation measurements. The numbers are **NOT COMPARABLE** with the paper's A100 latency or CPU/GPU memory figures.

Available RAM was below 6 GiB during this run. The measurement did not load a checkpoint or run model inference. T5 resource measurement remains blocked until a machine with at least 6 GiB free RAM (and suitable hardware) is available.

An earlier exploratory output [`resource-measurement-20261215.json`](resource-measurement-20261215.json) measured the same analysis path with CAPEC mapping disabled. It is superseded by the v2 run above and is not used in the matrix or reported summary.
