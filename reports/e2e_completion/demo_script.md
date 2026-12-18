# Guided E2E demo script (5–7 minutes)

## Launch

From the repository root:

```powershell
python -m gui.app --port 5000
```

Open `http://127.0.0.1:5000/demo`. This uses the local Flask UI and does not enable T5 live inference by default.

## Walkthrough

1. **Overview (45 sec):** Introduce the data → Resume6 workflow → mapping/lab/feedback architecture. Explain that the diagram reports component status rather than a completion percentage.
2. **Stage 1 (60 sec):** Show the local CVE benchmark/retrieval source, CWE context, CAPEC relationship/ranking modules, and dataset records. State that this is an offline research pipeline, not a preprocessing job running now.
3. **Stage 2 saved result (2 min):** Open `/demo/stage-2`, select the saved CVE-2021-44228 result, show `SAVED_INFERENCE_ARTIFACT`/`MODEL_GENERATED` provenance and exact raw text. Compare the parsed Explore and Experiment sections; point out that Exploit is missing.
4. **Quality limits (45 sec):** Explain that structural parsing is not semantic validation. CVE relevance is not evaluated, and this artifact has not been executed in a lab.
5. **Stage 3 (1–2 min):** Show direct CVE metadata matches separately from semantic candidates. Neither is proof of exploitability. Lab validation is not run. Feedback records are human-authored append-only evidence, not a training dataset.
6. **Optional local run page:** Only if a local T5 run was approved and passed checkpoint/RAM gates, open `/demo/runs/<run_id>`. Inspect the actual run output, static lab preflight, candidate review form, and feedback form. The current Apache static preflight reports `LAB_IMAGE_UNVERIFIED`; do not try to start it.
7. **Close (30 sec):** State that fresh inference needs adequate resources, and lab execution needs immutable image identity, a reviewed finite action adapter, and separate runtime approval. Do not claim reproduction until dual-target evidence and cleanup are verified.

## Optional live inference command

Only use on an approved machine with compatible dependencies and at least the configured 4 GiB available-memory threshold:

```powershell
python -m gui.app --checkpoint "C:\Users\HOANG MINH HIEU\v2a-t5-kaggle-packages\resume6-recovery-20261218-094520\downloaded\t5_stage1_resume6_outputs\final" --port 5000
```

The E2E route checks the local Resume6 manifest and hashes before model loading. This machine's final measured available RAM was 3,803,336,704 bytes, below the threshold, so a local live run is blocked before loading. No reference workflow is substituted for a failed T5 run.
