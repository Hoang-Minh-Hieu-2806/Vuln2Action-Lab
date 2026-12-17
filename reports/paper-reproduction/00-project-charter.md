Audit date: 2026-12-17 (Asia/Saigon). Repository SHA: `73cc7e6fd26a8173082ce1390f9d3850d9853f73`. Phase E0: source/data read-only; additive documentation only.

# E0 project charter and handoff

## Executive verdict: COMPLETE for E0 audit/design only

The original 13-page paper was located and read. Reports 01-14 supply the methodology, architecture, datasets, models, mapping, runtime, labs, evaluation, resources and roadmap inventories. This verdict does **not** mean the research is reproduced, data/models are accepted, or E1 is authorized. Comparable scientific reproduction remains unestablished; the proposed end-to-end slice is DESIGNED, not E2E_VERIFIED.

The audit identifies 22 paper requirements: 3 implemented at component level, 13 partially implemented, 4 missing, 2 unverified. These are unweighted inventory counts, not a reproduction percentage. Report 02 defines the categories. Two-model online orchestration and Docker validation are recorded separately as project extensions.

## Evidence and scope

Primary paper: Kumari and Yadav, *Vuln2Action: An LLM-based framework for generating vulnerability reproduction steps and mapping exploits*, Journal of Information Security and Applications 99 (2026), 104420, DOI [10.1016/j.jisa.2026.104420](https://www.sciencedirect.com/science/article/pii/S2214212626000505). Local source: parent-directory `B?i b?o ?? l?m d?a tr?n.pdf`, SHA-256 `27ca5946549421a1419d4aaee88594c63fd27e185c2178ed8a34dc5414554876`. Citations use printed/PDF pages 1-13. Figure 3 was visually inspected; its genuine page rendering is evidence, not a reconstructed diagram.

Source and small metadata were inspected directly. Existing graphify output served only as navigation. Historical reports are not proof of current runtime. No application/browser, model load/inference, unit/integration/model/lab test or experiment was run in E0. Fifteen source modules were parsed using Python AST; catalogs and metadata were read without executing project modules.

## Preflight and preservation

Branch `main`; local HEAD and local `origin/main` equal `73cc7e6f...`. Remote main was not independently queried during E0; the user/D3 remote report is distinct from a tracking ref. Initial dirty tree: only untracked `reports/demo-readiness/`; staged/unstaged tracked changes absent. E0 creates only `reports/paper-reproduction/`. Prior D3 files have a per-file SHA-256 preservation baseline. See `evidence/preflight.json`, `repository-preflight.json` and final integrity result.

Observed agent tree: current Codex PID 10096, parent Node wrapper 22820, code-mode child 20668. Session ownership was inspected during preflight. No other Codex/OpenCode was observed at preflight/recheck; no process was killed or subagent launched. This is time-bounded, not a guarantee against future writers. Recheck before each implementation phase.

## Scientific constraints

`SEED_45 = PROVENANCE_UNVERIFIED`. Notebook intention plus hashes/counts cannot authenticate the executed source split. Preserve historical metrics, notebooks, registry and reports; seeds 42-45 remain CLOSED. A different seed alone does not remove contamination from prior checkpoint training or evaluation exposure.

Paper statements conflict on executable outputs and some metrics. Reproduce the detailed textual workflow/mapping method with ambiguities declared; lab execution is a separate extension. Similarity is not probability, `is_verified_exploit=false` remains false, ranking policy remains UNDECIDED.

## Owner decisions before E1

1. Accept E0 findings; resolve or explicitly register paper data-scope/model/Stage-2 ambiguities in report 01.
2. Approve a new immutable source/dataset protocol; separately authorize author contact, downloads and license/storage plan. No author contact was sent.
3. Approve the E2/E3 sequencing proposal in report 13; Stage-2 training cannot precede accepted enrichment.
4. Approve the proposed CVE-2021-41773 canary-only slice and future isolated-lab design, or an evidence-backed alternative.
5. Approve resource budgets before reconstruction, GPU work, downloads or Docker. Report 11 ranges are estimates, not measurements.

E0 stops here. No E1, source modification, inference, training, Docker, large download, commit or push is authorized by this report.
