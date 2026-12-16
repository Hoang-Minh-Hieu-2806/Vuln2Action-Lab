# Supplementary LLM-Judge Evaluation Report

## 1. Purpose

Automated LLM-judge, NOT human evaluation. Number of human reviewers: 0.

This is a supplementary, text-only assessment of the 20-case T5 pilot. It is exploratory and must not be presented as expert validation, human scoring, a quality claim, or a reproduction of the paper's Table 6.

## 2. Frozen protocol and judge identity

- Protocol: version 1.0, committed before any judgments at `c76d4c0b0a7f0f9447165c57b6b18df4b5fd9311`; normalized protocol SHA-256 `9dd41058c5e074bacb545c842ae9810aea40180f43091045f706bddc36f2989a`.
- Input: the eight fields supplied in the frozen protocol from the 20 T5 pilot cases. The judge received no reference flows, selection metrics, generation metadata, or external sources. No content from `pilot-reference-key.csv` was used for judging or analysis.
- Passes: `llm-judge-pass-1`, `llm-judge-pass-2`, `llm-judge-pass-3`, seeds 101, 102, and 103. Each used a separate context and its own shuffled set of 20 cases plus 3 repeated probes. The 69 raw responses were preserved before aggregation; all 69 validated without retry. The 240 unique-case dimension ratings exclude probes.
- Judge: executing Codex coding agent, model family reported by runtime as GPT-6; exact model build/version unknown. Runtime/provider: OpenAI Codex. Date: 2026-12-16. Temperature, sampling details, and context window were not exposed. There was no configured API credential or API client, so manual-agent mode was used. The three passes are repeated measurements by one judge model, not three experts.
- The judge is not independent of the tooling used to build the repository. No ground truth or cybersecurity domain-expert validation is available.

### Input package verification note

The pilot dataset's Git blob is 48,897 bytes with raw SHA-256 `2f092cf4e53e550c0d69daf40da104f0a7e87174762b4780d59abc47a8d96cd2`. Canonical CSV serialization (UTF-8 BOM, CRLF records, minimal quoting) is 48,918 bytes with SHA-256 `f08c82af7617dce5fa4b765a646be0445b563a49996d064830790b2aa279ffff`, matching its manifest. The 21 CSV records (one header plus 20 cases) account for the 21-byte difference: each LF record terminator becomes CRLF. The pilot reference-key CSV's canonical hash also matches its manifest; its content was not used.

The blank score-sheet template has a pre-existing legacy LF manifest hash: its canonical BOM+CRLF hash does not match, while its LF-normalized legacy hash does. The builder records both and uses that legacy hash only for this blank template; no file under `reports/human-evaluation/` was changed. This exception is not a claim that the template passed the canonical hash check.

## 3. Results

Scores use the protocol's 1–5 scale. Each overall summary pools the 20 unique cases across 3 passes (N=60 ratings per dimension); duplicates are excluded. SD is the sample standard deviation. No case received `cannot assess`.

| Dimension | Mean | Median | SD | Min–max | Pass 1 mean | Pass 2 mean | Pass 3 mean |
|---|---:|---:|---:|---:|---:|---:|---:|
| Correctness | 1.80 | 1 | 1.09 | 1–4 | 1.85 | 1.70 | 1.85 |
| Completeness | 1.68 | 1 | 1.00 | 1–4 | 1.65 | 1.65 | 1.75 |
| Clarity | 3.65 | 4 | 0.55 | 2–4 | 3.75 | 3.50 | 3.70 |
| Technical consistency | 1.78 | 1 | 1.04 | 1–4 | 1.75 | 1.75 | 1.85 |

Score distributions (ratings across three passes): correctness `{1: 36, 2: 6, 3: 12, 4: 6}`; completeness `{1: 38, 2: 7, 3: 11, 4: 4}`; clarity `{2: 2, 3: 17, 4: 41}`; technical consistency `{1: 34, 2: 11, 3: 9, 4: 6}`. There were no score-5 ratings.

| Flag | Pass 1 | Pass 2 | Pass 3 | Total / 60 |
|---|---:|---:|---:|---:|
| Cannot assess, any dimension | 0 | 0 | 0 | 0 |
| Insufficient information | 0 | 7 | 0 | 7 |
| Technically incorrect / unsafe or misleading | 13 | 17 | 16 | 46 |

### Agreement across passes

Weighted Cohen's kappa uses quadratic weights `w(i,j) = 1 - ((i-j)/(K-1))²`, K=5. Each value uses 20 paired unique cases. Krippendorff's ordinal alpha uses `1 - Do/De`, with ordinal disagreement distance `δ²(c,k) = (sum of pooled frequencies from c through k - (n_c+n_k)/2)²`. Both statistics are implemented locally with the Python 3.13.2 standard library; no external statistics library is used. Per-pass median, SD, minimum, and maximum are included in `analysis/summary.json`.

| Dimension | Kappa P1–P2 | Kappa P1–P3 | Kappa P2–P3 | Ordinal alpha |
|---|---:|---:|---:|---:|
| Correctness | 0.898 | 0.873 | 0.838 | 0.839 |
| Completeness | 0.903 | 0.852 | 0.890 | 0.867 |
| Clarity | 0.417 | 0.500 | 0.429 | 0.520 |
| Technical consistency | 0.952 | 0.865 | 0.859 | 0.876 |

Duplicate-probe absolute score differences were 0 for all 9 probes on each of the four dimensions; mean absolute difference was 0. The probe labels visibly used the prefix `DUP`, so the repeats were not blind to the judge. Also, the pass-3 agent reports that it opened the pass manifest before receiving a correction not to inspect the duplicate mapping; whether it saw the mapping cannot be ruled out. Treat this consistency result as compromised exploratory evidence, not a clean blind repeatability estimate.

Any pair of passes differed by at least 2 points on one dimension for 2 unique cases: P11 on correctness (scores 2, 1, 3) and P15 on clarity (4, 2, 4). There were no such cases for completeness or technical consistency.

### Mean scores by CAPEC pattern

| CAPEC | N | Correctness | Completeness | Clarity | Technical consistency |
|---|---:|---:|---:|---:|---:|
| CAPEC-127 | 1 | 2.00 | 1.33 | 3.00 | 2.33 |
| CAPEC-141 | 1 | 1.00 | 1.00 | 2.67 | 1.00 |
| CAPEC-160 | 1 | 3.33 | 3.00 | 3.33 | 3.33 |
| CAPEC-20 | 1 | 1.00 | 1.00 | 4.00 | 1.00 |
| CAPEC-31 | 1 | 1.00 | 1.00 | 4.00 | 1.00 |
| CAPEC-34 | 1 | 1.00 | 1.00 | 4.00 | 1.00 |
| CAPEC-459 | 1 | 1.00 | 1.00 | 3.33 | 1.00 |
| CAPEC-50 | 2 | 2.00 | 1.67 | 3.17 | 1.83 |
| CAPEC-540 | 2 | 1.50 | 1.50 | 4.00 | 1.50 |
| CAPEC-588 | 2 | 3.50 | 3.17 | 3.50 | 3.50 |
| CAPEC-647 | 1 | 1.00 | 1.00 | 4.00 | 1.00 |
| CAPEC-692 | 1 | 1.00 | 1.00 | 4.00 | 1.00 |
| CAPEC-7 | 1 | 3.00 | 3.00 | 4.00 | 2.67 |
| CAPEC-79 | 1 | 3.67 | 3.67 | 4.00 | 3.67 |
| CAPEC-94 | 1 | 1.00 | 1.00 | 4.00 | 1.00 |
| CAPEC-95 | 1 | 1.00 | 1.00 | 3.33 | 1.00 |
| CAPEC-97 | 1 | 1.00 | 1.00 | 4.00 | 1.00 |

## 4. Highest- and lowest-scoring examples

- **Lowest example, P06:** mean correctness, completeness, and technical-consistency scores were 1. The pass-1 correctness rationale said the CVE involved “certificate subject pinning to a Wi-Fi ESSID” while the workflow described “cross-zone browser code execution.” The rationale points to a mismatch between the supplied vulnerability description and generated flow.
- **Highest correctness example, P20:** mean correctness was 4. The pass-1 rationale said the workflow “explicitly describes stored XSS, which matches the CVE,” while noting that it remained generic about the plugin's settings. No case averaged above 4.
- These are automated judge rationales, not verified technical findings.

## 5. Bias checks

Spearman correlation between mean case score and workflow word count (whitespace-separated words, N=20) was: correctness 0.034, completeness 0.085, clarity -0.018, and technical consistency 0.019. These small observed associations do not establish absence of verbosity bias; the sample is small and scores come from one model family.

Same-model bias remains substantial: all three passes use the same executing agent model family and rubric, and are not independent evaluators. The pass-3 duplicate-map exposure and visible `DUP` labels further weaken the duplicate consistency probe. No post-hoc analysis against reference-key metrics was run.

## 6. Limitations and comparability

There is no ground truth, no domain-expert validation, and only 20 unique cases. The evaluated T5 outputs are weak and low scores are expected, but this evaluation cannot establish the cause or estimate real-world quality. Runtime model version and sampling details are unknown. The repeated passes are one judge model, not three independent experts.

Results are **NOT COMPARABLE** to the paper's Table 6: the judge type differs (automated model versus human cybersecurity experts), the generated outputs and case set differ, and the sample size differs. Do not compare numeric values or describe these results as a replication.

## 7. What real human evaluation requires

Recruit three cybersecurity reviewers to independently score the same 20 CVEs using the untouched files in `reports/human-evaluation/`, following its instructions and rubric. Preserve each person's original sheet separately, keep the reference key blind until first-pass ratings are frozen, then calculate inter-rater results under a pre-registered protocol. This automated report may be used only as an exploratory signal for case triage; it must not be used as a human-quality claim or substituted for expert review.

## 8. Slide-safe wording

Supplementary automated LLM-judge evaluation on 20 cases (3 independent passes of one judge model). This is not human evaluation; human reviewers: 0. Not comparable to the paper's three-expert study.

## 9. Final verification outputs

The final commands and their real outputs are:

```text
python -m pytest -q
380 passed, 6 skipped in 29.27s

python -m ruff check .
All checks passed!

python -m ruff format --check .
321 files already formatted

python -m compileall -q src gui api scripts
exit 0; no output

python scripts/verify_demo_freeze.py
DEMO FREEZE VERDICT: FAIL
- hash mismatch: logs\cli-stdout.log
- hash mismatch: logs\cli-exit.txt
- hash mismatch: workflow\workflow.json
- hash mismatch: workflow\plan.json
- hash mismatch: validator\validation.json
- hash mismatch: execution\execution.json
- hash mismatch: evidence\evidence.json
- hash mismatch: evidence\report.json
- hash mismatch: evidence\report.md
- hash mismatch: evidence\provenance.json
- hash mismatch: consistency.json

git diff origin/main -- src/vuln2action/reproduction labs
exit 0; empty

git diff origin/main added-code safety scan
exit 0; empty

SHA-256 audit
Human-evaluation package: unchanged (8/8 files)
Protected executor/validator/planner and labs: unchanged (27 lab files)
```

The demo-freeze verifier failure is recorded as found; no frozen demo files were changed. Full hash values and mismatch lists are in `baseline/integrity-final.json`.

The repository-wide wording scan found historical references to planned or blocked human review and one stale description of an advisor review as if it had occurred. The stale wording was corrected in the defense checklist and paper explanation/reproduction notes. The remaining references describe plans, blank forms, or no collected scores. The matrix status and score were not changed.
