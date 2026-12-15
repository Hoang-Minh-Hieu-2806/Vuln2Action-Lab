# Security and reliability audit

## Controls observed in code/tests

- Reproduction uses manifest/allowlisted argv execution; model text is not converted directly into a shell command.
- Executor validates local targets, applies timeout, and has teardown; placeholder labs are refused. Simulation status remains distinct from PASS.
- ExploitDB connector is constrained to a fixed GitLab host, validates path/file suffix/identifier, disables redirects, uses timeout and size cap, checks UTF-8/NUL and caches content. Retrieved code is not imported or executed.
- API result lookup constrains run ID and resolved path to output directory.
- Flask/Jinja template autoescaping is used.
- Demo services bind localhost; no CORS wildcard observed.
- Tests cover non-local target refusal, allowlist, teardown failure, path traversal, connector validation and “never execute retrieved code” contracts.

## Risks and limits

- This was static review plus unit coverage, not penetration testing or dependency CVE scanning.
- Request/description payload size is not bounded consistently; consider denial-of-service limits before exposure beyond localhost.
- API accepts nonblank CVE-like strings without strict CVE syntax validation; local lookup usually limits data, but validation should be explicit.
- GUI contains stale “local 55k dataset” text despite a 3-record runtime fixture.
- GUI has literal `?` separators at several headings where arrows appear intended; usability/documentation issue, not security issue.
- `sentence-transformers` missing means SBERT path is not operational; do not silently treat fallback retrieval as SBERT.
- Audit did not start Docker or execute retrieved content. Isolation under adversarial container conditions was not verified here.

## Verdict

Static guardrails are meaningful and should remain in place. System is suitable for localhost research demo with simulation/reference semantics. Evidence does not support safe arbitrary exploit execution or production deployment.
