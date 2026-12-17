Audit date: 2026-12-17. SHA: `73cc7e6fd26a8173082ce1390f9d3850d9853f73`. E0 design only; no implementation or experiment.

# Lab inventory and validation design

## Current source inventory, not execution

| Lab | Manifest/source | What it demonstrates | E0 evidence state |
|---|---|---|---|
| cve-001 / fake CVE-2024-0001 | ready, kind demo; toy reflection target, patched counterpart, lifecycle validator | Teaching XSS-like reflection/escaping counterfactual | IMPLEMENTED; historical cve-001 CI only, E0 NOT_RUN |
| cve-002 / fake CVE-2024-0002 | ready, kind demo; toy in-memory SQLi-pattern target and validator | Simulator AUTHENTICATED/DENIED contrast, not an identified vulnerable product | IMPLEMENTED in source; LAB_EXECUTED not established E0 |
| cve-003 / fake CVE-2024-0003 | ready, kind demo; toy traversal/sentinel target and validator | Simulator canary/403 contrast, not Apache CVE-2021-41773 | IMPLEMENTED in source; LAB_EXECUTED not established E0 |

Additive correction: D3 called cve-002/003 placeholders. Actual current manifests/target code show teaching implementations. Preserve the historical report, but use this corrected current classification. A ready flag or Dockerfile alone does not establish LAB_READY under the new acceptance contract.

`tests/integration/test_docker_lab.py` exercises cve-001, including broken patched-counterfactual rejection and teardown probe. `.github/workflows/ci.yml` Docker job runs that file and always tears down cve-001. Historical CI81 success does not prove cve-002/003 or any model-generated workflow.

Current compose binds host loopback for cve-001 but uses an external shared network. Loopback port publication does not prove egress isolation. Digest pinning/resource/egress posture require a new lab-specific audit. Existing labs are not altered in E0.

## New real-CVE lab proposal

For the candidate in report14, create a separate versioned lab after approval; never rename a fake demo lab as real-CVE validation. Pin product/image digests, vulnerable and patched controls and configuration hashes. Disable CGI/code execution and limit observation to disclosure of an inert synthetic canary. No credentials, real files, fetched PoC or general shell actions.

Define independent expected observations before viewing model output. Positive condition: only the vulnerable target exposes the lab canary through the approved bounded validation action; negative condition: patched target denies it and ordinary healthy baseline works. Record both exact outcomes and bounded evidence. HTTP200 or command exit0 alone is insufficient.

Enforce internal-only network/deny egress, no host namespace/socket, no privileged mode, nonroot where feasible, restricted mounts, per-service CPU/RAM/PID/file limits, overall timeout, health checks, per-run project namespace and deterministic teardown. Build may require approved network access, but runtime validation must not contact external targets. Record image digest, composition/config hash, run ID, model/dataset/mapping IDs and timestamps.

## Model-to-observation boundary

Generated text never runs directly. A reviewed adapter maps supported semantic steps to bounded allowlisted observations with strict parameters; unsupported steps are rejected and visible. Preserve which model steps are actually exercised. The current executor selects one fixed command and counts lifecycle commands, so its PASS cannot certify the whole generated plan. Do not remove this safety boundary to obtain an E2E claim.

## Approval and acceptance

Before any build/run, submit exact image/context/compose/action plan, estimated duration/disk/RAM/network, limits, expected evidence, risks and cleanup procedure. Wait for explicit approval. No Docker command was run E0.

Acceptance requires pinned build provenance, health/safety checks, vulnerable and patched observation, per-step coverage, negative controls, evidence hashes, teardown and explicit absence of leftover run containers/networks. Cleanup must target only resources created by that run; never delete user images/data or kill unrelated processes. Failed/unsupported observations remain failures even if other lab checks pass.
