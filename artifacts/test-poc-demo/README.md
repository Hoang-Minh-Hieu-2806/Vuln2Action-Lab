# Test PoC demo artifacts

Static artifacts for the 3 test-set CVEs. See `docs/poc-demo-package-vi.md`
for the package summary and `labs/mini-lab-test-set/README.md` for the synthetic
localhost mini-lab used to run the read-only probes.

- `CVE-2000-1205/` — CAPEC-588, `xss_reflection_probe`
- `CVE-1999-0022/` — CAPEC-540, generic baseline only (no safe specific probe)
- `CVE-2002-2305/` — CAPEC-7, `sqli_error_probe`
- `lab_verification.json` — probe output from the synthetic mini-lab

Labels: `MODEL_GENERATED` (flow), `GENERATED_TEMPLATE` (exploit reference),
`NOT_EXECUTED` / `STATIC_ONLY` (generation), `SYNTHETIC_MINI_LAB` / `LAB_PROBE_ONLY`
(local lab run). Not a working exploit for the real CVEs.
