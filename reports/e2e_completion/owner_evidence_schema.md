# Owner image evidence schema v1

The machine-readable [schema](../../labs/cve-2021-41773-apache/owner-evidence.schema.json) is generated from the strict `OwnerImageEvidence` model. The [sample](owner_evidence_sample.FICTIONAL.json) deliberately contains **invalid fictional placeholders** and cannot be imported until every placeholder is replaced with genuine evidence. No sample hash is a real image identity.

One JSON file describes one of the exact Compose services: `vulnerable`, `patched`, or `verifier`. The top-level categories keep evidence origins separate:

| Category | Meaning | Trust treatment |
|---|---|---|
| `owner_assertion` | Owner's claimed registry/repository, top and selected manifest digests, platform, base, source, build inputs and observed version | Never treated as independently verified |
| `registry_metadata` | Optional exact raw top-level manifest bytes, base64 encoded, response media type/digest/source/time | Offline SHA-256 and descriptor consistency are checked; supplying bytes is still an owner claim about their origin |
| `ci_build_evidence` | Optional build ID, builder, subject, source/context/arguments/base/version | Cross-checked against assertion; no CI authentication or log signature is inferred |
| `cryptographic_evidence` | Optional reference, claimed subject, trusted identity/issuer or key fingerprint and verification-record reference | Exact subject is checked; signature, issuer, transparency and attestation are **not** cryptographically verified by intake |

All models reject unknown fields and Python type coercion. `schema_version` must be 1. Intake rejects duplicate JSON keys, secret/credential field names, PEM private keys, URL userinfo, files over 2.5 MB, future or timezone-free timestamps and values inconsistent with current source. The JSON Schema describes field shapes; the Python validator additionally checks hashes, media types, source files, Compose mapping and cross-section consistency. Neither check proves a registry actually served the owner-supplied bytes.

Immutable digest content has no fixed expiry; an old owner-supplied collection time remains an old observation rather than current registry availability. This schema does not accept a mutable tag lookup as identity. If an owner needs to establish current tag or publication state, provide a fresh independently checked registry observation. The secret filter blocks known secret-shaped fields and values, but cannot determine whether an arbitrary free-text value is confidential; the owner must review the packet before intake.

`build_context_sha256` is the lowercase SHA-256 of the project's sorted compact UTF-8 JSON serialization of the `source_identity.source_files` map (raw file SHA-256 values), without a `sha256:` prefix. It is **not** a Docker context tar hash or Git tree ID. `dockerfile_sha256` is the raw file-byte hash. `build_source_commit` must match either the lock's locally observed source-file last-change commit or its inspected HEAD; both have the recorded file bytes. This is still an owner assertion about the original build until a trusted build record links it to the subject digest. The exact original resolved arguments belong in `build_arguments`; secrets must never be included. The current source allows a non-secret run ID, an immutable base reference, and the Apache expected version; verifier has only an immutable base argument.

For a single-platform image, `manifest_digest` and `platform_manifest_digest` are the same digest; `config_digest` must match the manifest's config descriptor. For an OCI index or Docker manifest list, they are distinct identities. The selected descriptor must match the claimed `os/architecture[/variant]`, and its child bytes/config/platform still require separate evidence. A layer digest, image config ID, Git commit or tag is not a substitute for a manifest digest. `platform` must specify Linux; the project has not selected an architecture. A valid digest format alone cannot raise the level above `OWNER_ASSERTED`.

Apache versions stay 2.4.49 and 2.4.51. The verifier source does not select a Python patch release; `intended_version` is null. Any `observed_version` is only a claim until independent digest-bound evidence verifies it. The owner must not silently select an unrelated version or architecture. The lock remains unchanged and all final digest fields remain null.
