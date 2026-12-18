# Lab image provenance

Inventory is local source inspection only. No registry or daemon was queried; no digest is invented.

| Service | Image reference | Build/source declaration | Provenance |
|---|---|---|---|
| cve-001/vulnerable | `build-only` | ./target | UNVERIFIED |
| cve-001/patched | `build-only` | ./target | UNVERIFIED |
| cve-002/target | `build-only` | ./target | UNVERIFIED |
| cve-002/patched | `build-only` | ./target | UNVERIFIED |
| cve-003/target | `build-only` | ./target | UNVERIFIED |
| cve-003/patched | `build-only` | ./target | UNVERIFIED |
| cve-2021-41773-apache/vulnerable | `vuln2action/apache-41773-vulnerable:${V2A_LAB_RUN_ID:?V2A_LAB_RUN_ID is required}` | {'context': '.', 'dockerfile': 'target/Dockerfile', 'args': {'APACHE_BASE_IMAGE': '${V2A_APACHE_249_BASE_IMAGE:?provide an immutable Apache 2.4.49 base image}', 'APACHE_VERSION_EXPECTED': '2.4.49', 'V2A_LAB_RUN_ID': '${V2A_LAB_RUN_ID:?V2A_LAB_RUN_ID is required}'}} | UNVERIFIED |
| cve-2021-41773-apache/patched | `vuln2action/apache-41773-patched:${V2A_LAB_RUN_ID:?V2A_LAB_RUN_ID is required}` | {'context': '.', 'dockerfile': 'target/Dockerfile', 'args': {'APACHE_BASE_IMAGE': '${V2A_APACHE_251_BASE_IMAGE:?provide an immutable Apache 2.4.51 base image}', 'APACHE_VERSION_EXPECTED': '2.4.51', 'V2A_LAB_RUN_ID': '${V2A_LAB_RUN_ID:?V2A_LAB_RUN_ID is required}'}} | UNVERIFIED |
| cve-2021-41773-apache/verifier | `vuln2action/apache-41773-verifier:${V2A_LAB_RUN_ID:?V2A_LAB_RUN_ID is required}` | {'context': '.', 'dockerfile': 'validation/Dockerfile', 'args': {'VERIFIER_BASE_IMAGE': '${V2A_VERIFIER_BASE_IMAGE:?provide an immutable Python base image}'}} | UNVERIFIED |

Apache vulnerable and patched images are local derivatives using `APACHE_BASE_IMAGE`; their configured expected binary versions are 2.4.49 and 2.4.51. The verifier is another local derivative using `VERIFIER_BASE_IMAGE`. These variables do not establish registry publisher, architecture, base digest, or final image identity. All three lock entries are DIGEST_NOT_AVAILABLE. The Apache/Python project URLs in the lock identify intended upstreams, not verified image publishers.

The source Dockerfiles are available. All final runtime tags remain mutable and no image-lock entry is marked verified. Owner-supplied immutable final image identities, base references, platform manifests versus index digests, build attestations and verification date/source are still required. The checker compares exact service set, repository/reference/digest, expected version and declared provenance. A matching declared digest is not independently authenticated registry evidence.
