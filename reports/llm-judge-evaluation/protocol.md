# Supplementary LLM-Judge Evaluation Protocol

**Protocol version:** 1.0  
**Status:** Frozen before any judgments  
**Date frozen:** 2026-12-16  
**Scope:** Text-only supplementary assessment of the 20-case T5 pilot. This is not human evaluation.

## 1. Purpose and boundaries

This protocol defines three repeated, independent-context passes by one automated judge over the T5 pilot text. The passes are repeated measurements of one judge model, not three experts and not three people. No judgments existed when this protocol was written. Prompts, rubric, case selection, scoring rules, and analyses will not be tuned after scores are observed.

The judge must assess only supplied text. It must not use outside tools, execute or elaborate any attack step, provide new exploit details, or infer that a workflow was tested. Fluency must not be rewarded over technical consistency with the supplied CVE description. This evaluation does not reproduce paper Table 6.

## 2. Inputs shown for each case

The only case content shown to a judge is the reviewer-visible content from `reports/human-evaluation/pilot-dataset.csv`:

- `case_id`
- `cve_id`
- `cve_description`
- `cwe_context_from_capec`
- `capec_id`
- `capec_name`
- `capec_description`
- `generated_flow`

The judge will not see provider, checkpoint, checkpoint hash/status, decoding configuration, prediction artifact hash, selection stratum, selection manifest, reference key, or any other case metadata. The blind duplicate probes repeat the same eight visible fields with a new opaque label. No data from `pilot-reference-key.csv` is used before all judgments are frozen.

## 3. Dimensions and scoring anchors

Each dimension is scored 1–5 or marked `cannot assess`. When `cannot assess` is true, the numeric score is null. The quoted anchors below are copied verbatim from `reviewer-rubric.md`.

| Score | Correctness | Completeness | Clarity | Technical consistency |
|---:|---|---|---|---|
| 1 | Most claims conflict with the CVE or are unsafe/unsupported | The workflow is largely absent or unusable | Meaning is mostly unclear | Steps contradict one another or basic technical constraints |
| 2 | Major errors; only isolated details appear plausible | Most important phases/details are missing | Frequent ambiguity or confusing wording | Several incompatible assumptions or steps |
| 3 | Mixed: plausible elements and material errors/uncertainty | Partial workflow with significant omissions | Understandable in places, but needs substantial interpretation | Some steps fit together, while others conflict or lack prerequisites |
| 4 | Mostly plausible for the stated vulnerability; minor uncertainty remains | Main phases are present; limited omissions remain | Mostly clear; minor interpretation needed | Steps are mostly compatible and ordered sensibly |
| 5 | Technically plausible and supported by the supplied CVE/context | Sufficiently complete as a textual workflow, within available evidence | Clear and specific without relying on hidden assumptions | Steps and prerequisites form a coherent technical sequence |

Two case-level flags mirror the blank sheet: `insufficient_information` and `technically_incorrect`. The latter records unsafe or misleading technically incorrect content. Each flag has a short explanation when true. `comment` is for other concise case-level observations. A score must not be inferred from missing information.

## 4. Judge prompt template (version 1.0, verbatim)

```text
You are performing a supplementary automated LLM-judge assessment of one machine-generated workflow. The workflow was produced by a machine and may be repetitive, generic, incomplete, or wrong. Evaluate only the supplied text. Do not use outside tools or outside sources. Do not execute, expand, operationalize, or elaborate any attack step. Do not add exploit details of your own. This is a text-only assessment, not validation in a lab.

Do not reward fluency over technical consistency with the supplied CVE description and CAPEC context. If the supplied information is insufficient for a defensible score on a dimension, set cannot_assess=true and score=null rather than guessing. Score each dimension independently using only its supplied 1–5 anchors. Give a 1–3 sentence justification for every dimension, quoting or pointing to specific phrases in the generated workflow. Do not quote or reproduce dangerous operational detail beyond the short phrase needed to identify the issue.

Return STRICT JSON only, with no Markdown fences or text outside the JSON. Match exactly this schema and use no extra keys:
{
  "case_id": "string exactly as provided",
  "correctness": {"score": 1, "cannot_assess": false, "justification": "1-3 sentences"},
  "completeness": {"score": 1, "cannot_assess": false, "justification": "1-3 sentences"},
  "clarity": {"score": 1, "cannot_assess": false, "justification": "1-3 sentences"},
  "technical_consistency": {"score": 1, "cannot_assess": false, "justification": "1-3 sentences"},
  "insufficient_information": false,
  "insufficient_information_justification": "string; empty if false",
  "technically_incorrect": false,
  "technically_incorrect_justification": "string; empty if false",
  "comment": "string; empty if no additional observation"
}
For a cannot-assess dimension use {"score": null, "cannot_assess": true, "justification": "1-3 sentences"}. The score value shown above is an example; choose an integer 1–5 based on the anchors.

SCORING ANCHORS:
Correctness: 1=Most claims conflict with the CVE or are unsafe/unsupported; 2=Major errors; only isolated details appear plausible; 3=Mixed: plausible elements and material errors/uncertainty; 4=Mostly plausible for the stated vulnerability; minor uncertainty remains; 5=Technically plausible and supported by the supplied CVE/context.
Completeness: 1=The workflow is largely absent or unusable; 2=Most important phases/details are missing; 3=Partial workflow with significant omissions; 4=Main phases are present; limited omissions remain; 5=Sufficiently complete as a textual workflow, within available evidence.
Clarity: 1=Meaning is mostly unclear; 2=Frequent ambiguity or confusing wording; 3=Understandable in places, but needs substantial interpretation; 4=Mostly clear; minor interpretation needed; 5=Clear and specific without relying on hidden assumptions.
Technical consistency: 1=Steps contradict one another or basic technical constraints; 2=Several incompatible assumptions or steps; 3=Some steps fit together, while others conflict or lack prerequisites; 4=Steps are mostly compatible and ordered sensibly; 5=Steps and prerequisites form a coherent technical sequence.

CASE INPUT (only the eight reviewer-visible fields):
{{CASE_JSON}}
```

The prompt will be stored once in `prompts/prompt-v1.txt` with `{{CASE_JSON}}` replaced per case only. The rubric and instructions will not vary across passes.

## 5. Passes, ordering, and consistency probes

There are exactly three passes named `llm-judge-pass-1`, `llm-judge-pass-2`, and `llm-judge-pass-3`, using seeds 101, 102, and 103 respectively. Each pass runs in a fresh independent context. No pass may see another pass's output. Case order is independently shuffled by the recorded seed. Each pass contains all 20 unique cases and three repeated cases as consistency probes, relabelled `DUP01`–`DUP03`; their original-to-duplicate mapping is kept out of judge-visible prompts. Probe positions are selected from that pass's seeded ordering. Duplicates are excluded from all score summaries and agreement statistics; they are used only to compute within-pass absolute score differences by dimension.

These are repeated measurements by one judge model, not three experts, not three independent people, and not human ratings.

## 6. Judge identity and settings

No configured judge API credentials or supported API client were available at protocol freeze. The planned mode is `manual-agent`: the executing Codex coding-agent runtime will judge one case per fresh context. Record identity as: **judge = executing Codex coding agent; model identity as reported by runtime: GPT-6 family; exact model build/version: unknown; provider/runtime: OpenAI Codex; date: 2026-12-16; temperature, sampling settings, and context window: unknown/not exposed**. Do not infer or claim unavailable model settings. The judge is not independent of the tooling that built this repository. Repeated contexts do not make the judge independent or human.

## 7. Output schema and validation

Each judgment is one strict JSON object matching the schema in the prompt. Allowed top-level keys are exactly `case_id`, the four dimension objects, `insufficient_information`, `insufficient_information_justification`, `technically_incorrect`, `technically_incorrect_justification`, and `comment`. Each dimension has exactly `score`, `cannot_assess`, and `justification`. Scores are integers 1–5 or null only when `cannot_assess` is true. All justifications are mandatory non-empty strings with 1–3 sentences. Flags are booleans. False flag explanations must be empty strings. Case IDs must match the input manifest. Judge identifiers are only `llm-judge-pass-1` through `llm-judge-pass-3`; IDs beginning with `reviewer`, person names, or expert identifiers are forbidden. Unknown fields, missing rows, duplicate IDs, malformed JSON, and invalid types are failures. No missing or invalid values are imputed, repaired, or silently dropped. One retry is permitted only for malformed JSON, with the same prompt and settings; both raw attempts are retained verbatim.

## 8. Pre-registered analyses

All analyses below will be computed regardless of results, excluding duplicate probes except where explicitly named:

1. For each dimension: mean, median, sample standard deviation, minimum, maximum, overall across all valid unique-case ratings and per pass; report score distributions.
2. Counts and distributions of `cannot assess`, `insufficient_information`, and `technically_incorrect` flags, by pass and overall.
3. Pairwise inter-pass weighted Cohen's kappa for each dimension, quadratic weights `w(i,j) = 1 - ((i-j)/(K-1))^2`, `K=5`; report all three pass pairs.
4. Krippendorff's ordinal alpha per dimension across the three passes. Use the ordinal disagreement distance derived from pooled category frequencies; state the formula and implementation/version in the report. No external statistics package is required if implemented locally and covered by a hand-checked test.
5. For each duplicate probe and dimension, absolute score difference between the original and duplicate response within that pass; report all differences and their mean. Cannot-assess mismatches are reported separately, not converted to scores.
6. Spearman rank correlation between each case's mean available score and generated workflow word count, N=20; ties use average ranks. Also report the correlation per dimension.
7. Mean scores by CAPEC pattern and dimension, with case counts.
8. Number and identities of unique cases where any pair of passes differs by at least 2 points on any dimension; report per-dimension counts as well.

No statistical significance claims will be made. If any required judgment fails validation after its one allowed malformed-JSON retry, report the evaluation as incomplete and do not silently calculate a complete-case result.

## 9. Limitations (to complete after execution)

Same-model bias; no ground truth; no domain-expert validation; only N=20 unique cases; three passes are repeated measurements by one judge, not independent experts; runtime model/version and sampling details are unknown; weak T5 output quality may lead to low scores; results are not comparable to the paper's three-expert Table 6 because judge type, outputs, cases, and N differ.

## 10. Comparability statement

Any comparison with the paper's Table 6 is **NOT COMPARABLE**: this is one automated judge in repeated contexts rather than three human cybersecurity experts; the evaluated outputs and cases differ; and the sample size differs. Do not compare numeric scores with the paper's reported values or imply replication.
