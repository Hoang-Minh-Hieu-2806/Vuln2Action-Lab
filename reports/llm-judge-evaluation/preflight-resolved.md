# LLM-judge evaluation preflight - RESOLVED for pilot input

- Branch: `feat/llm-judge-eval`; baseline HEAD: `be44132ff1c48ab85a2db039bf41fadb30a96aae`.
- Baseline: `python -m pytest -q` -> 372 passed, 6 skipped; Ruff check passed; Ruff format check reported 313 files already formatted.
- No judge API credentials, client, or API tool are available. The evaluation will use three separate manual-agent contexts if protocol and input verification pass.
- `pilot-dataset.csv` passes the amended canonical CSV hash: raw Git blob is 48,897 bytes, SHA-256 `2f092cf4e53e550c0d69daf40da104f0a7e87174762b4780d59abc47a8d96cd2`; canonical serialization is 48,918 bytes, SHA-256 `f08c82af7617dce5fa4b765a646be0445b563a49996d064830790b2aa279ffff` (matches manifest). It has 21 CSV records: one header plus 20 cases; converting each LF record terminator to CRLF adds exactly 21 bytes. The Windows worktree has CRLF conversion enabled and is 48,922 raw bytes; after parsing and normalizing embedded line endings, canonical serialization returns the expected 48,918 bytes and hash.
- `pilot-reference-key.csv` canonical hash matches its manifest entry; its contents were not used for judging. `selection-manifest.json` raw hash matches its manifest entry.
- `reviewer-score-sheet-template.csv` has a platform line-ending discrepancy: the raw worktree hash differs, its LF-normalized hash matches the recorded manifest hash, but the amended BOM+CRLF canonical form does not. This blank form is not shown to the judge. The input builder must record and enforce the manifest's stored canonicalization scheme transparently; no file in the protected directory may be edited.
- All eight files under `reports/human-evaluation/` and all protected source/lab hashes match the Phase 0 baseline; see `baseline/integrity-after.json`. No file under that directory has been modified.
- API credentials were absent; provider/model settings will be recorded as the executing Codex runtime, exact model version/settings unknown.
