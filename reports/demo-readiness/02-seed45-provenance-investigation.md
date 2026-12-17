# Seed-45 provenance investigation

**Verdict: `PROVENANCE_UNVERIFIED`.** This is not a verified fixed-test result. The audit did not rerun the evaluation, change source data, or rewrite the JSON artifacts.

## Evidence chain

1. `eval_status.json` says `status=COMPLETE`, `split=validation`, and 1,549 rows written. `metrics.json` also says `split=validation`, `rows=1549`.
2. Notebook source cell locates `/kaggle/input/**/flow_test.jsonl` under the seed-45 dataset and copies it to `group_split_test_eval_data/flow_validation.jsonl`.
3. The next notebook cell calls `scripts/evaluate_t5.py --dataset ... --split validation`. The evaluator chooses the validation-named file for that argument and records the argument as the artifact split. Thus `validation` is accurately recorded by the evaluator, even though the notebook author intended the copied rows to be the fixed test input.
4. A later notebook cell copies `eval_manifest.json` and metrics to the output. The checked-in evaluation output has no `eval_manifest.json`; the training-output directory has no `group_split_test_metrics.json`. The source `flow_test.jsonl`, copied `flow_validation.jsonl`, dataset version/hash, saved notebook outputs, and runtime log are also absent.
5. Notebook metadata names datasets `ttalgies/v2a-stage1-seed45-split` and `ttalgies/v2a-stage1-resume6-output`, but has no dataset version or file hash. Notebook source is not proof that a particular Kaggle run executed those exact cells against those exact bytes.
6. `group_split_check.json` contains expected/written split counts and a manifest SHA string, but no membership rows or source manifest to independently verify the 1,549 CVE IDs.

## Counts and hashes

`predictions.jsonl` has 1,549 non-empty rows and 1,549 unique CVE IDs. This verifies output size/uniqueness only; it does not prove split membership. Detailed read-only output is `evidence/seed45-artifact-audit.json`.

CRLF normalization yields SHA-256 values matching the historical README claims:

- `metrics.json`: normalized `d7a5461dfb30aea527ac81bace46d3499052c98c09bb948b019e47b3e11acbcf`; raw worktree bytes `2854cdc5d21d05c4a7dbab514c3777c09c2b31ff07393e1ed3ae6196be923e0b`.
- `predictions.jsonl`: normalized `8dbfb9c3c907e4be3d94594421e5bd53f629d2faf718a569ebc24d0da84f94ce`; raw worktree bytes `556f623f2f526993ed350de0e68af0be52e7a31c3825bb01a127159ea9b2eb8f`.

This confirms content identity after newline normalization with the README’s pinned values, not test-split provenance. The output is 1,549 rows as claimed, but “all rows belong to seed-45 test” cannot be independently established from checked-in source artifacts. No inference is made from row count.

## Documentation conflict and disposition

The evaluation-output README calls it fixed-test; the split registry and stage-1 protocol call seed 45 a once-run test. `eval_status.json`/`metrics.json` call it validation. The group-split plan explains the notebook’s copy-and-rename workaround, which supports intended test input but cannot authenticate the executed source artifact. Therefore the README/registry do not contain enough evidence to assert test membership.

Keep seed 45 closed to prevent reuse, but treat the reported BLEU/ROUGE as **validation-labeled artifact metrics with intended test input, provenance unverified**. Do not use them as held-out test/generalization evidence until the original seed-45 source split, immutable version/hash, and evaluation manifest/run outputs are recovered. Do not fix metadata by changing `validation` to `test`.

The historical README and registry were not changed because evaluation artifacts and historical reports are immutable within this audit. The additive reconciliation is recorded here and in `03`, `04`, `10`, and `11`.
