# Human evaluation pilot rubric

This is a project pilot rubric. It does not reproduce the paper's Table 6 and it does not produce consensus unless three reviewers independently complete the same cases.

Rate each criterion from 1 to 5, or select **Cannot assess**. Use **Insufficient information** and **Technically incorrect** flags when appropriate. Do not infer that a generated step has been validated in a lab.

| Score | Correctness | Completeness | Clarity | Technical consistency |
|---:|---|---|---|---|
| 1 | Most claims conflict with the CVE or are unsafe/unsupported | The workflow is largely absent or unusable | Meaning is mostly unclear | Steps contradict one another or basic technical constraints |
| 2 | Major errors; only isolated details appear plausible | Most important phases/details are missing | Frequent ambiguity or confusing wording | Several incompatible assumptions or steps |
| 3 | Mixed: plausible elements and material errors/uncertainty | Partial workflow with significant omissions | Understandable in places, but needs substantial interpretation | Some steps fit together, while others conflict or lack prerequisites |
| 4 | Mostly plausible for the stated vulnerability; minor uncertainty remains | Main phases are present; limited omissions remain | Mostly clear; minor interpretation needed | Steps are mostly compatible and ordered sensibly |
| 5 | Technically plausible and supported by the supplied CVE/context | Sufficiently complete as a textual workflow, within available evidence | Clear and specific without relying on hidden assumptions | Steps and prerequisites form a coherent technical sequence |

## Reviewer decisions

- **Cannot assess:** the supplied case lacks enough information for a defensible rating. Leave the numeric score blank.
- **Insufficient information:** identify the missing fact in the comment field. This may be selected alongside a score when only part of a criterion is assessable.
- **Technically incorrect:** identify the specific statement or step and why it is incorrect.

The generated-flow file intentionally hides the reference flow. Complete the first-pass scores before opening `pilot-reference-key.csv`. Then review the reference and record any changes in a second-pass comment; keep the first-pass score and rationale unchanged in the raw sheet. Scores from different reviewers must remain separate until all reviewers finish.
