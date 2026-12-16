# 02 — Benchmark Provenance and Leakage

## Primary evaluation set

`evaluation/datasets/capec_independent.json` identifies itself as independent CVE→CAPEC evaluation: labels come from CAPEC `Example_Instances` naming the CVE; candidate pools come from CAPEC `Related_Weakness` expansion; queries are NVD descriptions. SHA-256: `93128e50b5f694214f46b269979da151acc6f3a9860a06b151a718e937ad49c8`.

The local builder `scripts/build_capec_independent.py::extract_capec_example_labels` scans full Example_Instances text for CVE IDs and stores matching CAPEC IDs with a 400-character evidence excerpt. The primary benchmark has 21 cases: 19 CWE sources labeled `nvd`, 2 labeled `cwe-observed-examples`; 21/21 excerpt/citation pairs were verified against the current CAPEC XML snapshot. This confirms traceability to local source text, not human semantic review. The dataset has no per-row review status field. Labels are illustrative and non-exhaustive as its metadata itself states.

The benchmark's ground-truth labels do not come from the CWE→CAPEC candidate closure. They are nevertheless drawn from the same CAPEC release used for candidate generation; source-version dependence and lexical overlap remain. Each stored excerpt was verified as a substring of a full `Example_Instance` that also contains the case CVE citation (same instance, not merely same CAPEC entry). Six queries contain a phrase matching a CAPEC name (naive phrase check), while no query contains a CAPEC ID. These are potential lexical overlap, not proof of leakage. Do not tune on this fixed evaluation set.

## Circular diagnostic set

`evaluation/datasets/capec_benchmark.json` contains 120 cases. The evaluator independently confirmed that all 120 labels equal the CAPEC relation closure of their `label_source_cwe`. This set is relationship-derived and circular for judging that relation source or selector; it is excluded from ranking quality metrics.

## Independent evaluation limits

- There is no train/dev/test split; this is one frozen 21-case test-style set.
- Only 12/21 labels occur in the direct CWE-derived candidate pool; 9 labels are unreachable before ranking.
- The direct-relation method ranks candidates derived from the same relation source; its ordering is only a deterministic baseline, not independent semantic relevance evidence.
- Local MITRE examples are illustrative labels, not exhaustive annotations of every CVE attack pattern.
- Historical benchmark CVEs and current XML snapshot version may differ; labels were checked against this checked-out snapshot, not upstream history.
- No independent human adjudication or precision/recall claim is available.

Classification: **descriptive/diagnostic ranking evaluation with source-traceable labels; not a comprehensive independent accuracy benchmark**.
