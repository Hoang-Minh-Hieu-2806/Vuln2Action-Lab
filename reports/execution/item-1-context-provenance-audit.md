# Item 1 — Input, context flow, and checkpoint provenance

Audit date: 2026-12-14. Scope: Stage 1 checkpoint `checkpoint-3465`, T5 inference, Flask GUI, and API pipeline. No model training or exploit execution was performed.

## Findings

### Training input versus inference input

The checkpoint is the Stage 1 `t5-base` run at `data/external/stage1_ttalgies/t5_stage1_paper_target_fp32/checkpoint-3465`. Its local trainer state records epoch 5 and global step 3465. The associated training notebook calls `scripts/train_t5.py` on `flow_train.jsonl` with `--target-field target` and does not pass `--include-capec` or `--source-prefix`. `train_t5.py` defaults to `include_capec=False` and an empty source prefix, then tokenizes the dataset `input` field. `flow_dataset.py::build_flow_row` sets this field to the CVE description. The later resume run record also explicitly documents `include_capec=false`, `source_prefix=""`, input/target length 512.

Before this change, `build_model_input()` added a task prefix, CVE ID, CWE values, and CAPEC candidates. Those fields were not in the evidenced Stage 1 training input. The mismatch was real. It is now corrected to serialize the CVE description alone. Retrieved contexts remain in the typed API outcome and `Workflow.context_summary`; they are not silently represented as model conditioning for this checkpoint.

| Field | Training | Inference after fix | Conclusion |
|---|---|---|---|
| CVE description | Dataset `input` | `CveRecord.description` | Matched |
| CWE | Not included by the configured Stage 1 preprocessing | Not included in model input | Matched |
| CAPEC | `include_capec=false` | Not included in model input | Matched |
| `Candidate attack patterns` | Absent | Absent | Matched |
| Task prefix / CVE ID | Absent from dataset `input` | Absent | Matched |
| Context serialization | Not part of model input | Contexts retained separately in API/workflow evidence | Deliberate separation |
| Tokenizer | Loaded from model/checkpoint path during training | Loaded from the same configured checkpoint directory | Matched by path; no separate tokenizer hash was recorded |
| Max input length | 512 | Settings default 512 | Matched for the audited checkpoint configuration |

### GUI and API context trace

- API: `/analysis` calls `analyze_cve`; it builds retrieval contexts, passes them to the selected generator, and returns `AnalysisOutcome.contexts`. T5 input serialization now ignores these contexts for conditioning but `flow_to_workflow` preserves their summary. A regression test checks both the API `contexts` array and workflow context summary.
- GUI: CAPEC selection is reference material shown beside the generated flow. Previously the selected CAPEC ID was incorrectly assigned to `CveRecord.cwe` and `generate_flow` received an empty context list. The GUI now uses an empty CWE list, passes the selected CAPEC as a typed reference context, labels it as not included in the checkpoint's model input, and displays the model input protocol.
- CLI: pipeline uses the same T5 provider and context builder. Contexts are retained on the typed outcome and workflow summary; the Stage 1 prompt uses only the CVE description.

### Checkpoint provenance

The local weight file was SHA-256 hashed directly. Full digest, size, UTC modification time, architecture, trainer state, source evidence, and hash scope are in `item-1-checkpoint-provenance.json`.

- Checkpoint ID shown externally: `checkpoint-3465`; absolute local path is not returned to clients.
- Weight hash: `966d29384dc6217d429847195ee91754daa0d00f40ffd6a70e1f7881ef55fdc3`.
- Hash scope: `model.safetensors` only, not the complete checkpoint directory.
- Backend `Workflow` now carries `checkpoint_id`, `checkpoint_sha256`, `checkpoint_provenance_status`, and `input_protocol`; these fields are serialized in the API result.
- GUI displays checkpoint ID, hash status, hash when available, input protocol, and the separately displayed reference context.
- Hashing is cached by resolved file path, size, and modification time. A missing weight file returns `UNAVAILABLE` and no hash.
- Architecture and trainer state are present. A checkpoint-local `training_config.json` is not present, so full training provenance remains `PARTIAL`; the stage/config are supported by the associated notebook, run report, and training code, not guessed from the weights.

## Changes made

- `src/vuln2action/generation/t5.py`: CVE-description-only serialization; cached SHA-256 and metadata helper; short checkpoint ID and provenance on generated `Workflow`.
- `src/vuln2action/domain/workflow.py`: API schema fields for checkpoint hash/status and input protocol.
- `gui/app.py` and `gui/templates/index.html`: remove CAPEC-as-CWE error, pass explicit reference context, display hash/status and distinguish reference context from model input.
- `tests/unit/test_generation_t5.py`: training/inference serialization, hash metadata, missing checkpoint, and generated provenance checks.
- `tests/unit/test_gui.py`: context/reference separation and no false CWE assignment.
- `tests/unit/test_quality_fixes.py`: API context preservation regression.

## Tests

Command: `python -m pytest -q tests/unit/test_generation_t5.py tests/unit/test_gui.py tests/unit/test_quality_fixes.py`

- First run: 1 failed, 44 passed. Failure was a mistaken expected fixture ID (`CAPEC-1` instead of the fixture's actual `CAPEC-66`); implementation output correctly used `CAPEC-66`.
- Rerun after correcting the test expectation: **45 passed**.
- No model load, full GUI server session, Docker, or lab execution was part of this test run.

## Remaining limitations

- Hash identifies the local weight file only. Reproducing the whole checkpoint requires hashes for tokenizer/config and every checkpoint file.
- The exact original checkpoint training configuration is not embedded beside the weights; association is based on checkpoint/run artifacts and checked-in notebook/code.
- The Stage 1 model is still a low-diversity checkpoint according to prior group-test outputs. Matching the training input protocol does not establish generation quality or semantic validity.

Item 1 is complete for the verified input mismatch, GUI/API context preservation, and local weight provenance. Phase 2 may proceed using existing local datasets and prediction artifacts; no result should be presented as a new model quality result until Item 2 analysis is complete.
