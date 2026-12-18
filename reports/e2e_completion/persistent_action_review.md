# Persistent action review ? implementation verification, 2026-12-18

Implementation: **IMPLEMENTED / UNIT_TESTED / STATIC_VERIFIED** within the local configured-reviewer policy. Overall project verdict: **BLOCKED_EXTERNAL_IMAGE_VERIFICATION**. No runtime verification or active dispatcher exists in this change. Execution is always `EXECUTION_NOT_IMPLEMENTED`.

## Storage and lifecycle

`ReviewStore` extends the project's existing run-directory JSON evidence storage; no database, dependency or parallel approval service was introduced. Existing mapping reviews/feedback retain their separate meanings and do not authorize actions. The old in-memory `ActionApproval` helper remains a policy helper only; neither the new GUI route nor resumed E2E readiness uses it as proof of persistence.

Each proposal has a UUID directory under `<run>/action_reviews/<proposal_id>/`. Events use contiguous `00000000.json`, `00000001.json`, ... files. Initial event is PENDING. Human APPROVED/REJECTED/INVALIDATED decisions append events bound to the initial request. Automatic EXPIRED events are appended when an approved TTL elapses. History is reloaded, schema/identity/hash-chain checked, and the latest persisted event resolved before validation. Decisions never overwrite earlier events. Prior events are linked through `previous_event_hash`; an approval requires no later rejection/invalidation/expiry.

An explicit replacement proposal for the same step/action/parameters/lab supersedes its previous proposal in the static aggregation. Both histories remain visible. The replacement begins PENDING and needs fresh approval; expiry or invalidation cannot be undone by reapproving the old proposal, including through an intermediate rejection. Different typed proposals remain separately reviewed. Approval means permission for the particular fixed proposal only; it does not establish step semantics or CVE relevance.

## Durable record fields

| Requirement | Persisted representation |
|---|---|
| Review ID / event ID | `event_id` UUID; proposal ID in `proposal_id` |
| Run ID | `run_id`, also bound inside `request.run_id` |
| Workflow hash / step | `request.workflow_sha256`, `request.step_id` |
| Action ID / registry version | `request.action_id`, `request.registry_version` |
| Canonical parameters / hash | `request.parameters`, `parameters_hash` |
| Target identity | fixed `request.lab_id` plus `request.parameters.target` |
| Request hash | `request_hash` |
| Reviewer / decision / reason | `reviewer`, `decision`, `reason` |
| Creation / expiry | UTC `created_at`, `expires_at` (null for initial pending event) |
| Schema / sequence / prior event | `schema_version=1`, `sequence`, `previous_event_hash` |
| Integrity / execution | `integrity_sha256`, `execution_status=EXECUTION_NOT_IMPLEMENTED` |

Target identity is the statically configured lab/service, not a claim about a running container or verified image contents. Image readiness is independently gated. No arbitrary URL, command, path, port, action name or additional action parameter is accepted.

## Canonical hashes and validation

Canonical serialization uses compact JSON with sorted string keys, explicit null values and UTF-8. Non-finite numbers and non-string object keys are rejected. Integral floats, including negative zero, normalize to integers; other finite floats use Python JSON's shortest round-trip representation. Schema v1 action requests contain strings and a typed parameter object, avoiding floating-point ambiguity in real approval requests. This is documented project serialization, not a claim of full RFC 8785 compatibility or Unicode normalization.

The request hash covers the complete typed `ActionRequest`: run, workflow hash, step, action, registry version, lab and canonical parameters. Display text, client session fields and timestamps are excluded. Parameters have a separate canonical hash. Every persisted event is rechecked against the initial request/parameter hashes, request schema and run identity.

Validation emits `REVIEW_NOT_FOUND`, `REVIEW_PENDING`, `REVIEW_REJECTED`, `REVIEW_EXPIRED`, `REVIEW_INVALIDATED`, `WORKFLOW_HASH_MISMATCH`, `REGISTRY_VERSION_MISMATCH`, `TARGET_MISMATCH`, `PARAMETER_HASH_MISMATCH`, `REQUEST_HASH_MISMATCH`, or `REVIEW_INTEGRITY_FAILURE` as applicable. An action/step/run difference changes the exact request hash. Unknown decisions/schema versions, duplicate event IDs, bad sequence/chain, inconsistent request fields, malformed timestamps, future events, corrupt/missing files and invalid current reviewer policy cannot pass. State mismatch against an approved request appends INVALIDATED with the exact mismatch reason. Restoring old workflow fields does not restore an invalidated approval.

The default approval TTL is 3600 seconds; submissions accept only integer TTLs from 1 to 86400 seconds. UTC-aware expiry is checked on reload, rather than trusting a browser clock. Expired approvals remain in history and are resolved as EXPIRED. A reviewer policy change invalidates earlier approval under the newly configured local identity. No timezone-free timestamp is accepted.

## Atomicity, concurrency and corruption

Writers acquire an exclusive `.writing` directory, check the caller's `expected_event_hash`, write a uniquely named temporary file, flush/fsync it, then publish a final event via atomic no-overwrite hard link. Temporary file removal follows publication. Concurrent writers cannot both publish from the same predecessor; retries with the old hash conflict. Duplicate proposal IDs cannot overwrite an existing directory. Reads fail closed during a write or when the event file set changes while reading. Unknown schemas and malformed JSON fail closed.

An interrupted temporary write/publication leaves a marker or temporary file that blocks validation. Stale locks are not silently removed and temporary records never become approvals automatically. A human must inspect storage and preserved evidence before any explicit recovery; this phase performs no recovery/deletion. A filesystem without required hard-link support fails closed. These checks cover process interruption and concurrent local submissions; power-loss durability of directory metadata depends on the filesystem/OS and was not physically tested.

Hashes and chained checksums detect corruption and inconsistent edits. They are not cryptographic reviewer signatures or protection against a local owner rewriting the entire history, deleting its tail and recomputing all hashes. That threat requires an independently anchored/signed head or a protected audit service; no stronger guarantee is claimed by this local application. OS access to the evidence directory is part of the local trust boundary.

## API and GUI

`GET/POST /api/e2e/runs/<run_id>/actions` and matching `/demo/runs/<run_id>/actions` use the same service/store. POST `operation=propose` accepts only step/action/target. POST `operation=review` accepts proposal ID, configured reviewer, decision, reason, expected latest event hash and optional TTL. GET returns the validated history/current result. INVALIDATED is a supported review decision. Storage read/create/history/resolve/validate/export operations also exist as service methods.

After every submission, the route reopens history and recomputes readiness from persisted data and current static lab configuration. It never uses a session approval. The GUI shows proposal/run/step/action/target/parameters, request hash, decision, exact validation reason, reviewer, timestamps, expiry, preserved history, replacement status and explicit NOT EXECUTED. Historical run reports are labelled immutable creation snapshots and link to current persisted reviews.

Review routes require a loopback peer and local Host; cross-site Origin/Referer/Fetch Metadata requests are rejected. This narrows existing local server boundaries; it does not authenticate a person. `ACTION_REVIEWER` defaults to `local-owner`, a configured local identity. A caller who controls local application access and knows that identity can submit reviews; no remote authentication or signed human identity is claimed. Pydantic errors return a bounded input-validation reason rather than echoing submitted values; storage OS errors do not expose paths.

## E2E and evidence

On a structurally valid supported MODEL_GENERATED workflow, E2E persists a fixed CHECK_TARGET_HEALTH proposal for the first workflow step as PENDING; it does not run that action. Incomplete/review-required workflows do not receive automatic proposals. `inspect_action_readiness` resumes from an existing run without inference: reload history, validate current workflow/registry/request, resolve approval and perform static preflight. GUI calls this same function. The actual image lock remains blocked.

Aggregation returns BLOCKED_BOTH, BLOCKED_IMAGE_IDENTITY, BLOCKED_ACTION_REVIEW or STATIC_READINESS_COMPLETE for the corresponding mock-tested combinations. An additional BLOCKED_STATIC_PREFLIGHT guards any other failed static safety prerequisite. None transitions to EXECUTED, CVE_REPRODUCED, EXPLOIT_VERIFIED or REPRODUCTION_VERIFIED. Even a completely green synthetic static scenario retains `execution_status == EXECUTION_NOT_IMPLEMENTED`, `lab_execution == NOT_RUN` and `reproduction_verdict == NOT_RUN`.

Every event is itself durable review evidence. `ReviewStore.export()` returns the full chain plus a canonical export checksum. Submission/resume export writes fresh UUID snapshots and byte-hash manifests under `<run>/action_review_evidence/`, using the existing evidence writer. Earlier run metadata/evidence is not rewritten when a decision changes. To check an export independently: remove its top-level integrity hash and recompute canonical SHA-256; for each event remove its integrity hash, recompute SHA-256, check sequence, IDs, run/request/parameter hashes, and check `previous_event_hash` against the prior digest. Snapshot manifests instead hash the exact stored UTF-8 bytes and record byte length. Automated tests implement these independent checks.

## Verification and limits

[Focused test log](blocker_resolution_20261218T081608Z/focused_tests.txt): 95 passed. [Full suite](blocker_resolution_20261218T081608Z/full_tests.txt): 909 passed, 6 existing Docker opt-in tests skipped. Tests use temporary directories, fake generators, controlled clocks and mock failures; no model inference or Docker operation occurred. GUI persistence checks use Flask test clients and a re-created app; no live browser visual inspection or remote authentication test is claimed.

The three unresolved image identities prevent actual STATIC_READINESS_COMPLETE. Static approval is not reachability, vulnerability validation, exploit success or CVE reproduction. Runtime dispatch remains absent from this workflow, and the execution endpoint remains disabled.
