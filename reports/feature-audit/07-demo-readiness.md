# Demo readiness

## Recommended 5-minute demo

1. Run `python scripts/verify_demo_freeze.py`; show 14 hashes verified and state verdict is `SIMULATED`.
2. Start API locally if demonstrating routes: `python -m uvicorn api.main:app --host 127.0.0.1 --port 8000`.
3. Start GUI locally using the documented reference-only launch: `python gui/app.py --checkpoint .\checkpoint-disabled --port 5000` (this audit verified via in-process TestClient, not browser interaction).
4. Enter `CVE-2024-0001`; explain data is a local sample fixture, not NVD live search.
5. Show CWE/CAPEC and TF-IDF similarity as ranking score, not accuracy.
6. Show the reference flow explicitly labeled as CAPEC catalog content. If T5 output is shown, label it separately as local model output and disclose observed unstructured result.
7. Show ExploitDB references only as metadata/source references. Do not execute retrieved code.
8. Explain `SIMULATED` vs historical toy-lab `PASS`: the latter is a separate fixed-marker cve-001 lab artifact, not validation of a T5-generated exploit.

## Demo scenario matrix (~7 minutes)

| Demo scenario | Required setup | Execution command/action | Expected result | Actual evidence | Status |
|---|---|---|---|---|---|
| Frozen artifact integrity | Local repository and Python deps | `python scripts/verify_demo_freeze.py` | Hash verification succeeds; verdict remains SIMULATED | Fresh audit: 14 SHA entries verified | DEMO READY |
| CLI pipeline | Installed project entry point | `vuln2action --sample CVE-2024-0001 --json-only` | rule_based workflow, SIMULATED | Smoke exit 0; unknown sample exit 2 | DEMO READY WITH LIMITATIONS |
| GUI local fixture | Flask app/test client; no T5 checkpoint required | Start per README on localhost, enter `CVE-2024-0001` | Local CVE, CAPEC ranking, reference flow distinct from generated flow | In-process TestClient verified; no browser interaction run during audit | DEMO READY WITH LIMITATIONS |
| Actual T5-generated flow | Local `models/t5-capec-flows` and ML stack | Run only if prepared; do not use paper checkpoint for the short demo | Model output shown with checkpoint provenance | One local inference loaded, but output was repetitive and missed all phases | NOT DEMO READY as a successful result |
| SBERT ExploitDB code retrieval | sentence-transformers package + approved model + corpus | Not run | Ranked exploit-code source with provenance | Dependency/model unavailable | BLOCKED |
| Vulnerable/patched lab | Docker and isolated fixture | Do not launch as part of this audit demo | Real toy-lab validation and teardown | Historical local artifact PASS; same-SHA remote CI PASS; no fresh local run | DEMO READY WITH LIMITATIONS |

Suggested pacing: 1 min scope/verifier, 2 min CVE and CAPEC, 1 min CLI/API status, 1 min reference-vs-generated distinction, 1 min lab evidence semantics, 1 min limitations/Q&A.

## Evidence and limitations

- Safe default demo: frozen reference/rule-based SIMULATED artifact.
- Frozen artifact verifier ran and passed; its result is still not Docker PASS.
- `artifacts/demo/cve-001/evidence/report.json` records a historical PASS toy lab; do not present it as the same run as the freeze.
- Docker local test was not run in audit. Remote CI run #61 did execute the lab successfully on the same SHA.
- T5 local checkpoint smoke generated repetitive, unstructured output; do not use it as successful exploit reproduction.
- SBERT retrieval is unavailable on this environment.

## Failure recovery

If GUI model initialization fails, set an explicit nonexistent checkpoint via the project’s supported configuration/environment path and use reference-only mode. If API/model is unavailable, fall back to verifier + CLI simulation. Do not modify frozen artifacts to improve the demo.

## Screenshot checklist

- CVE sample identifier and “local fixture” context.
- CWE/CAPEC mapping and score semantics.
- Reference flow label distinct from generated-flow state.
- SIMULATED validator status.
- Retrieval source/provenance where available.
- Limitations visible or stated verbally.
