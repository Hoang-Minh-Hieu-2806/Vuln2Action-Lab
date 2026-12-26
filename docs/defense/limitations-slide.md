# Limitations & readiness slide

Use this slide to state what is verified and what is not. Do not merge the four
readiness dimensions into one status.

## 1. Engineering — READY

- CI run #10/#11 success on Python 3.11 and 3.12; Ruff pinned to 0.17.3.
- Local: 327 passed, 7 skipped (6 Docker opt-in, 1 FastAPI absent globally).
- API verified inside isolated venv on `127.0.0.1` only; 4 routes returned 200.
- Evidence writes are atomic; provenance digest and path guards verified.

## 2. Demo — READY WITH KNOWN LIMITATIONS

- Frozen demo: `final-cve001-20261123T065251Z`; 14/14 SHA-256 entries verified,
  `consistency.all_pass=true`, verdict `SIMULATED`, provider `rule_based`.
- Verify read-only with `python scripts/verify_demo_freeze.py`.
- CLI, evidence, provenance, report JSON/Markdown and two screenshots are present.
- GUI fixture is local-only: 3 sample CVEs; `/`, `/health`, `/api/analyze` return 200.
- GUI now labels `reference_flow` explicitly and reports `generation_status=unavailable`;
  it never labels CAPEC reference flow as T5-generated.
- Docker lab validation not run; no real `PASS`/`FAIL` claim.

## 3. Research — PARTIAL (observed validation only)

- Kaggle kernel `alexdannguyen/v2a-stage1-resume-checkpoint-3465` is `COMPLETE`;
  resume `3465 → 4158`, epoch 6, FP32 on 2×T4.
- Artifacts in `data/external/resume_cp3465/`: config, trainer state, metrics,
  11,089 predictions and kernel log; SHA-256 inventory in `docs/t5-stage1-final-vi.md`.
- Observed validation: BLEU 0.4802, ROUGE-L F1 0.5659 on 11,089 rows.
- Leakage 11,083/11,089: not generalization, not independent evaluation,
  not paper-comparable, not successful paper reproduction.
- Checkpoint-4158 weights are not local; epoch-5 checkpoint-3465 is local.
- Human evaluation: **N=0 reviewer**. Pilot packet 20 CVE test T8 is ready
  (`reports/human-evaluation/`, zip `artifacts/human-eval/reviewer-packet-t8test-20-20261225.zip`)
  but no human reviewer is available; no scores were filled. Supplementary
  LLM-judge (3 passes, one model family) is not human evaluation and not Table 6.
- Group-split manifest verified: 171 disjoint groups, overlap 0. Fixed test was
  evaluated once: BLEU 0.1640 / ROUGE-L F1 0.2808 on 8,303 rows. The test has
  17 CAPEC-level reference targets and the model has 18 unique outputs; the
  row-level unique ratio alone does not prove severe mode collapse. Some CAPEC
  groups have concentrated outputs. Stage-2 v2 seed-46 fixed test: BLEU
  0.1605 / ROUGE-L F1 0.2259 on 2,112 rows, below majority-reference baseline
  (0.5708 / 0.6055), 15 unique outputs / 17 references, 744/2,112 outputs omit
  the Exploit phase; historical seed-43 was 0.2817 / 0.3711 (10,117 rows).
  Neither is paper-comparable or evidence of quality.

## 4. Defense — READY WITH LIMITATIONS

Defend the engineering and caveated negative-result story only. Do **not** claim:

- full paper reproduction or 50 completed epochs;
- T5 fine-tuned effectiveness from the local demo;
- three-expert human evaluation or Table 6 reproduction;
- generalization on the leaked validation split (11,083/11,089 targets overlap train);
- real Docker PASS/FAIL from simulated runs.

## 5. Future work

- Dataset diversity: only 176 distinct CAPEC flow targets cover 55,420 rows;
  rebuild with per-CVE exploit-grounded targets before claiming generalization.
- Human evaluation: N=0; if a reviewer becomes available, send the prepared
  20-case T8 pilot packet (`artifacts/human-eval/reviewer-packet-t8test-20-20261225.zip`)
  and report it as a 1-reviewer pilot, not the paper's 3-expert Table 6.
- Docker CI verification: GitHub Actions run #19 on commit `56d4bd0` is success;
  local Docker validation was not run.
- PoC/exploit reference cho 3 CVE test T8 là template tĩnh read-only (`NOT_EXECUTED`/`STATIC_ONLY`), không phải exploit chạy được; probe chỉ chạy trên mini-lab tổng hợp localhost.
- Paper §2.4 exploit-code retrieval: SBERT maps descriptions/paths only; no code
  is downloaded, so that stage remains unimplemented by design.
- FLAN-T5-base training completed on the frozen T8 split (5 epochs; checkpoint verified;
  training-output dataset ready); its eval kernel is queued and no FLAN result exists yet.
  A local rule-based CPU measurement covers 20 pilot
  CVEs × 3 repeats but excludes T5 and lab execution; it is not comparable to A100.
- The separate historical epoch-5 T5 measurement on 5 CVEs is also not comparable
  to the paper's A100 protocol.
- Live labs `cve-002/003` need real target apps and validators, not proxy markers.

## Evidence pointers

- `docs/defense/defense-claims-vi.md`
- `docs/defense/demo-script-vi.md`
- `docs/t5-stage1-final-vi.md`
- `docs/evaluation/t5-group-split-plan.md`
- `data/external/resume_cp3465/`
- `docs/paper-deviation-report-vi.md`
- `artifacts/demo/final-cve001-20261123T065251Z/`
- `scripts/verify_demo_freeze.py`
- `reports/execution/finalization-campaign-report.md`
- `reports/execution/pony-tail-optimization-report.md`
- `data/processed/reproduction/DEMO_FIXTURE.md`

## Q&A line

"Local CLI/API/evidence path is reproducible and CI is green; Stage 1 observed
validation has real artifacts, but leakage blocks generalization and reproduction
claims."
