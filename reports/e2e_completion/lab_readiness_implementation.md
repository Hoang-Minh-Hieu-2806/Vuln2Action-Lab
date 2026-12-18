# Lab readiness engineering

Verdict: LAB_READINESS_PARTIALLY_IMPLEMENTED

Starting and final HEAD: 6989282cd3c29db61d1c71810e5433e707580a94, branch main. Existing uncommitted changes preserved. No commit/push.

Added image-lock schema/checker, fixed typed action proposal/approval policy, privilege checks in existing preflight, and immutable run-scoped readiness bundles. E2E run persistence writes lab_readiness/ after static inspection. GUI shows lock inventory/provenance diagnostics and pending adapter policy. Execution API remains fail-closed.

| Component | Implemented | Unit tested | Static verified | Runtime verified |
|---|---|---|---|---|
| Image inventory | IMPLEMENTED | UNIT_TESTED | STATIC_VERIFIED | BLOCKED |
| Image provenance | IMPLEMENTED | UNIT_TESTED | BLOCKED | BLOCKED |
| Digest lock | IMPLEMENTED | UNIT_TESTED | BLOCKED | BLOCKED |
| Compose consistency | IMPLEMENTED | UNIT_TESTED | STATIC_VERIFIED | BLOCKED |
| Network policy | IMPLEMENTED | UNIT_TESTED | STATIC_VERIFIED | BLOCKED |
| Resource limits | IMPLEMENTED | UNIT_TESTED | STATIC_VERIFIED | BLOCKED |
| Privilege audit | IMPLEMENTED | UNIT_TESTED | STATIC_VERIFIED | BLOCKED |
| Action registry | IMPLEMENTED | UNIT_TESTED | STATIC_VERIFIED | BLOCKED |
| Fixed adapter | IMPLEMENTED | UNIT_TESTED | STATIC_VERIFIED | BLOCKED |
| Approval binding | IMPLEMENTED | UNIT_TESTED | STATIC_VERIFIED | BLOCKED |
| Lab preflight | IMPLEMENTED | UNIT_TESTED | BLOCKED | BLOCKED |
| Evidence integrity | IMPLEMENTED | UNIT_TESTED | STATIC_VERIFIED | BLOCKED |
| E2E integration | IMPLEMENTED | UNIT_TESTED | STATIC_VERIFIED | BLOCKED |
| GUI integration | IMPLEMENTED | UNIT_TESTED | STATIC_VERIFIED | BLOCKED |

The adapter is a policy/request construction module only. Approval recording, proposal UI and runtime handler integration remain incomplete. The preflight does not authenticate remote image provenance, query Docker, or grant readiness merely from digest syntax. Runtime is never started in this phase.

## Exact files added or changed in this phase

- `labs/cve-2021-41773-apache/image-lock.json` (new; unverified lock entries)
- `src/vuln2action/reproduction/image_lock.py` (new)
- `src/vuln2action/reproduction/action_adapter.py` (new)
- `src/vuln2action/reproduction/lab_preflight.py` (extend existing untracked implementation)
- `src/vuln2action/evidence/lab_readiness.py` (new)
- `src/vuln2action/pipeline/e2e.py` (extend existing untracked implementation)
- `gui/templates/e2e_run_result.html` (extend existing untracked template)
- `tests/unit/test_lab_readiness.py` (new)
- `reports/e2e_completion/lab_image_provenance.md` (new)
- `reports/e2e_completion/fixed_action_adapter.md` (new)
- `reports/e2e_completion/lab_security_audit.md` (new)
- `reports/e2e_completion/lab_preflight_report.md` (new)
- `reports/e2e_completion/lab_readiness_implementation.md` (new)
- `reports/e2e_completion/test_report.md` (append verification)
- `reports/e2e_completion/blockers_and_approvals.md` (append blockers)

Other dirty paths existed at phase start and were preserved. No original checkpoint, saved inference, old run evidence, Compose or Dockerfile was changed.


## 2026-12-18 blocker-resolution continuation ? current implementation

Final verdict: **BLOCKED_EXTERNAL_IMAGE_VERIFICATION**. Earlier implementation sections above are retained as historical evidence. The current continuation completes durable action review and its static E2E/GUI integration; it does not complete image identity or runtime dispatch.

| Capability | Implemented | Unit tested | Static verified | Externally verified | Runtime verified |
|---|---|---|---|---|---|
| Three-service inventory and intended Apache versions | Yes | Yes | Yes | Apache software scope only | No |
| Immutable final image digests/platforms | Checker only | Synthetic fixtures | Blocked for all three | No | No |
| Exact verifier Python release | No selected version | Missing version blocked | Blocked | No | No |
| Persistent proposals and decision history | Yes | Yes | Yes | Not applicable | No |
| Canonical binding, expiry, invalidation, integrity | Yes | Yes | Yes under local-owner policy | No signed identity claim | No |
| GUI/API persisted reload and local boundary | Yes | Flask clients/app restart | Yes | No remote authentication claim | No live browser claim |
| E2E static resume and evidence export | Yes | Yes | Yes | No image readiness claim | No |
| Runtime dispatcher/execution | Not implemented in this workflow | Disabled response asserted | Disabled | Not applicable | No |

Changed source details and the prior dirty diff are documented in [repository_changes.md](repository_changes.md). Reports: [image identity](image_identity_resolution.md), [persistent review](persistent_action_review.md), [test report](blocker_resolution_test_report.md). Run-scoped logs, source observations, actual static preflight and preservation hashes are under `blocker_resolution_20261218T081608Z/`.

Validation: 95 focused tests passed; full suite 909 passed, 6 unchanged Docker opt-in tests skipped. Ruff lint/format (233 files), compile and diff checks passed. Original baseline was reported as 852 passed/6 skipped; it was not used as a substitute for rerunning the suite. Start/end HEAD remains 6989282cd3c29db61d1c71810e5433e707580a94 on main. Existing dirty/untracked paths remain; no evidence was overwritten, model checkpoints changed, or commit/push made. The image lock remains explicitly unverified and static readiness remains blocked. Execution endpoint: EXECUTION_NOT_IMPLEMENTED.
