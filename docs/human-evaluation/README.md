# Human evaluation package

Status: **CANDIDATE PACKAGE GENERATED — BLOCKED (AWAITING 3 REVIEWERS + AUTHORITATIVE SPLIT)**.

Files:
- `protocol.md` — rubric, flags, aggregation, safety instructions.
- `reviewer-form.md` — one block per case, separate reference section.
- `cases.json` — candidate list of 20 CVE ids with provenance.
- `sampling-and-data-format.md` — authoritative sampling, JSONL schema and
  advisor instructions. No scores are filled.

## Why it is not sendable yet

1. `data/processed/reproduction/` is absent on this machine. The authoritative
   case list is `splits.json["human_eval_20"]`, produced by
   `src/vuln2action/connectors/reproduction.py:make_splits`. `cases.json` contains
   the source list `PAPER_HUMAN_EVAL_CVES`, which may be padded deterministically
   when a CVE is outside the selected cutoff.
2. A candidate package now exists at
   `artifacts/human-eval/candidate-rule-based-20261201/`: 20 real CVE descriptions
   from `data/external/t8_dataset/flow_validation.jsonl`, deterministic seed 42,
   rule-based workflows, reviewer packet, separate reference material,
   provenance, manifest and blank score template.
3. It is still not authoritative and not scored: no authoritative
   `splits.json["human_eval_20"]` and no external advisor were available. No
   score has been filled and none will be filled by the team.

## To make it sendable

- Obtain `splits.json` from the dataset owner or rebuild the dataset.
- Replace `cases.json["cve_ids"]` with the exact `human_eval_20` list.
- Replace the candidate case list with the exact `human_eval_20` list.
- Regenerate workflows with the chosen authoritative provider/checkpoint.
- Fill dataset sha256, checkpoint id and settings in the form header.
- Send `protocol.md` + the generated reviewer packet to **three** independent
  reviewers (1 industry + 2 academia, matching the paper's Table 6 protocol).
- Keep three separate score sheets; consensus must be computed from their ratings
  and disagreements resolved by discussion. Do not fill scores as a team.

Current blocker: no authoritative `splits.json["human_eval_20"]` and no three
reviewers were available at audit time. The candidate package remains blank and
is not evidence for any human-evaluation score.

## T5 pilot package from T8 test (20 cases, actual model output)

`reports/human-evaluation/` contains a ready-to-send single-reviewer pilot:
20 distinct CVEs from the T8 group-disjoint test split, actual T5 generated
flows, a separate reference key, a blank 20-row score sheet and verified
LF-normalized package hashes. Status is `READY_FOR_REVIEW` but
**NOT EVALUATED, N=0 reviewer** — no scores have been filled. If one advisor
scores it, report it as **pilot evaluation — 1 reviewer**, not as the paper's
three-expert Table 6 consensus. Details and instructions:
`reports/human-evaluation/README.md`,
`reports/execution/human-evaluation-status-20261224.md`.

## Non-claims

- Three reviewer slots are reserved but empty; no expert has scored anything yet.
- Not a reproduction of the paper's Table 6.
- No workflow execution by the reviewer.
- No fabricated or pre-filled scores.
