# Instructions for reviewers

1. Use `pilot-dataset.csv` and the blank score sheet. Each row is an observed T5 output from the recorded group-split evaluation artifact; it is not a synthetic placeholder and it has not been lab validated.
2. For the first pass, assess only the CVE description, CAPEC context and generated flow. Do not open `pilot-reference-key.csv` yet. Score correctness, completeness, clarity and technical consistency independently. Mark **Cannot assess** rather than guessing.
3. Record every material technical error and missing prerequisite in the comment column. Do not execute commands or treat the text as an instruction to test a real target.
4. After all first-pass scores are saved, open `pilot-reference-key.csv` for the reference comparison. Keep first-pass ratings intact; add any second-pass observations in comments.
5. Submit one completed sheet per reviewer. Do not combine ratings with another reviewer and do not negotiate consensus before individual forms are preserved.

The checkpoint weight files are not in this checkout, so the pilot records the remote checkpoint identifier and output artifact hash but labels model-weight SHA-256 as `UNAVAILABLE`. The CAPEC-related CWE context comes from the local MITRE CAPEC catalog; it is not claimed to be the authoritative CWE assignment for the CVE.

The coordinator should not share `selection-manifest.json` until first-pass scoring is complete because it contains sampling BLEU values. The generated-flow dataset itself does not contain those values.
