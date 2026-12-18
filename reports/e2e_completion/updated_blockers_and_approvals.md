# Owner-evidence intake blockers and approvals — 2026-12-18

**Phase verdict: OWNER_EVIDENCE_INTAKE_READY. Static image identity remains blocked.** This verdict means the local intake, consistency checks, append-only history and preflight consumption are implemented; it does **not** mean any final image is verified or runnable. Execution remains `EXECUTION_NOT_IMPLEMENTED`.

| Service | Source intent | Owner packet | Final/base digest | Platform | Built version | Current level |
|---|---|---|---|---|---|---|
| vulnerable | Apache 2.4.49, `target/Dockerfile` | Absent | Unknown | Unselected | Unverified | `NO_EVIDENCE` |
| patched | Apache 2.4.51, same Dockerfile with distinct argument | Absent | Unknown | Unselected | Unverified | `NO_EVIDENCE` |
| verifier | Python release not pinned, `validation/Dockerfile` | Absent | Unknown | Unselected | Unverified | `NO_EVIDENCE` |

The image lock still contains null final digests/digest types/platforms and explicit blocked statuses. The public registry responses recorded in the previous phase (Hub 404, Registry V2 401) are inconclusive. The local source commit and file hashes are source facts, not a digest-bound build record. No owner evidence was imported. Synthetic tests use temporary files/manifests only; their hashes are not real image identities.

The owner needs the exact registry/repository/tag location (or original local artifact location), raw top/selected platform manifest and config identity, chosen Linux architecture, exact base manifest and its version evidence, original build source commit/files/arguments/run/builder, and digest-bound Apache/Python version evidence. If signing or attestation is claimed, provide the complete statement and a verification record against the expected publisher identity. The owner should select the verifier's exact Python patch release and platform; source compatibility alone cannot select it. Do not send credentials or secrets. See [requirements](image_owner_evidence_requirements.md) and [schema](owner_evidence_schema.md).

No approval is sought to build, pull, start, exploit, infer, publish or modify the runtime gate. A future independent verifier must authenticate owner material before the lock can be changed to `VERIFIED_DIGEST` or static readiness declared complete. If no original artifact/build records exist, a new build/publication plan and the canary design option require separate owner approval. No approval is inferred from an intake event.
