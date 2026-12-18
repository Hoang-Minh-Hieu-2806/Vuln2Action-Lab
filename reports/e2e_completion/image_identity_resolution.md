# Image identity resolution ? 2026-12-18

Verdict: **BLOCKED_EXTERNAL_IMAGE_VERIFICATION**. None of the three final image digests is verified. This is static source investigation, with read-only external documentation access; no Docker command or image acquisition occurred.

| Service | Intended version | Repository | Digest type | Digest | Source | Status |
|---|---|---|---|---|---|---|
| vulnerable | Apache HTTP Server 2.4.49 | `vuln2action/apache-41773-vulnerable` | Unresolved | Unavailable | Compose, target Dockerfile, Apache advisory/archive | VERIFIED_SOURCE_UNVERIFIED_DIGEST |
| patched | Apache HTTP Server 2.4.51 | `vuln2action/apache-41773-patched` | Unresolved | Unavailable | Compose, target Dockerfile, Apache advisory/archive | VERIFIED_SOURCE_UNVERIFIED_DIGEST |
| verifier | Python exact release unresolved (`python-runtime` is a role marker) | `vuln2action/apache-41773-verifier` | Unresolved | Unavailable | Compose, validation Dockerfile, Python upstream | VERSION_UNVERIFIED |

All Compose image tags are `${V2A_LAB_RUN_ID:?V2A_LAB_RUN_ID is required}`. No concrete run tag or published registry manifest is recorded. These names describe project derivatives, not upstream official images. The final registry publisher is unverified; Docker Hub is only the default interpretation of the unqualified names. No alternate image/version was substituted.

## Service investigation

| Service | Software and purpose | Base input / official library repository required by project | Platform | Existing provenance / lock |
|---|---|---|---|---|
| vulnerable | Apache 2.4.49, CVE-2021-41773 path traversal comparison | `V2A_APACHE_249_BASE_IMAGE`, `docker.io/library/httpd` | No Compose platform or selected architecture | `target/Dockerfile`, expected-version build argument and role/version labels; no base/final digest, attestation or actual binary evidence |
| patched | Apache 2.4.51, patched counterfactual for the same request | `V2A_APACHE_251_BASE_IMAGE`, `docker.io/library/httpd` | Unresolved | Same target Dockerfile/configuration with 2.4.51 expectation; no verified image correspondence |
| verifier | Fixed local dual-target validation helper, no independent vulnerable CVE target | `V2A_VERIFIER_BASE_IMAGE`, `docker.io/library/python` | Unresolved | `validation/Dockerfile` copies verifier.py and requires `python`; no exact Python release/base/final identity |

Local evidence: `labs/cve-2021-41773-apache/{README.md,lab.yaml,docker-compose.yml,image-lock.json,target/Dockerfile,validation/Dockerfile}`. The README/controller constrain base repository names; environment input names do not prove actual values. No local credentials or environment image values were read. The target Dockerfile declares a version-string check during a future build; no build or binary inspection occurred. It also generates a random canary, so source/version alone cannot predict the final derivative digest. Source configuration and labels are intent, not runtime or image-content evidence.

## Upstream findings

Apache identifies 2.4.49 as affected by CVE-2021-41773. Its first fix was 2.4.50; related incomplete-fix CVE-2021-42013 was fixed in 2.4.51. Thus the project's 2.4.51 comparison is intentional; it is not a version mismatch or a claim that 2.4.51 has no other vulnerabilities. [Official advisory](https://httpd.apache.org/security/vulnerabilities_24.html).

The [official archive](https://archive.apache.org/dist/httpd/) lists both historical source releases and signature/checksum links. The [2.4.49 release header](https://raw.githubusercontent.com/apache/httpd/2.4.49/include/ap_release.h) declares 2/4/49 and a non-development build. The 2.4.51 release header could not be opened through the web tool; archive/advisory evidence establishes that release instead. No archive signature was cryptographically verified.

Current [Docker Official Images httpd metadata](https://raw.githubusercontent.com/docker-library/official-images/master/library/httpd) lists later maintained tags, rather than these two historical versions. This establishes supersession in maintained source metadata, not deletion from a registry. Actual historical/final image availability remains unknown. [Python release information](https://www.python.org/downloads/) and [official Python image metadata](https://raw.githubusercontent.com/docker-library/official-images/master/library/python) cannot choose a Python release absent from project configuration.

## Read-only method and limitations

Sources were accessed through the web tool on 2026-12-18. Exact source identifiers, claims, confidence and failed attempts are recorded in [source_observations.json](blocker_resolution_20261218T081608Z/source_observations.json). Some results are provider-cached, including the 2.4.49 header (reported crawl two months earlier). These observations are not signed attestations or raw registry manifests.

Anonymous tag-metadata attempts were made for each repository using `https://hub.docker.com/v2/repositories/vuln2action/apache-41773-<service>/tags?page_size=1`. Each returned ?URL not accessible via this tool.? No HTTP deletion conclusion, image manifest or registry digest was obtained. No authentication token was requested, used or printed. A concrete run tag is missing in any event. Reading unrelated upstream tags cannot resolve these final derivatives.

## Digest semantics and offline checks

An [OCI index](https://raw.githubusercontent.com/opencontainers/image-spec/main/image-index.md) digest identifies a multi-platform descriptor. A [platform manifest](https://raw.githubusercontent.com/opencontainers/image-spec/main/manifest.md) digest identifies an image manifest for one platform. Config digests identify image configuration objects; layer digests identify content layers. Neither config nor layer digests satisfy final image identity. A Git commit or source archive checksum is also not a container image digest.

The checker accepts explicitly typed OCI/Docker manifests; index/list entries additionally require a selected platform child digest. It checks the exact project repository, expected and software versions, Compose platform, digest syntax, timestamp, provenance declaration and matching registry evidence fields. Offline declarations still need external authentication and source/binary correspondence review; synthetic tests are not real image verifications. Actual lock fields for digest, architecture and digest type stay null. No AMD64 assumption was made.

## Missing evidence and next action

For each final derivative, the owner must identify an existing trusted publication and supply the exact repository/tag, raw registry manifest and digest/media type, selected OS/architecture, version correspondence and base identities/build provenance. For an index, supply the selected child manifest and platform linkage. The verifier additionally needs an explicit Python patch release and base variant. A local image ID is not a registry manifest digest. The current mutable Compose run tags must later be aligned with verified immutable final references and selected platforms through a separately reviewed configuration change.

If the final derivatives have never been published, a final registry digest cannot exist yet. Any future build/publish/acquisition is outside this phase and needs separate owner authorization. No such action is requested or performed now. Keep all three images blocked; overall static readiness is not complete.
