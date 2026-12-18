# Fixed action adapter

Implemented in `src/vuln2action/reproduction/action_adapter.py`. Registry version: apache-metadata-v1.

The only supported requests are CHECK_TARGET_HEALTH, READ_TARGET_METADATA, CHECK_SERVICE_VERSION. Targets are fixed Compose roles vulnerable/patched. Parameters forbid extras; URL, port, command, path and executable fields are rejected. Registry timeout is 3 seconds and response bound 4096 bytes. No handler, subprocess, network request or Docker invocation exists in this policy module.

Explicit operator-selected action and step IDs are required. Natural language is never interpreted as executable behavior. The existing Workflow schema and structural validator are reused. Proposal requires matching workflow hash, known model provenance, matching CVE/lab, complete structure and an existing step.

Approval binds the canonical request hash (run, workflow hash, step, action, parameters, target, lab and registry version), reviewer, decision, review time and expiry. Changed request content invalidates approval. These are local review records, not authentication against a malicious Python process owner. Approval is not lab verification. Runtime request dispatch remains EXECUTION_NOT_IMPLEMENTED.

Remaining gaps: proposal/review persistence and operator UI are not connected; only registry and pending policy state are shown. There is no runtime handler, and approval never enables execution. Full adapter workflow readiness remains blocked.
