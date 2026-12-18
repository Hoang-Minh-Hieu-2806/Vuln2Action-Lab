# Read-only image registry verification ? 2026-12-18

Verdict: **BLOCKED_OWNER_EVIDENCE_REQUIRED**. No final manifest was obtained for any of the three project-specific image names. All digest types, platforms, publication timestamps, build attestations and signatures remain unknown.

| Image repository | Docker Hub tag API | Registry V2 tags API | Tags / manifest / platforms / publication / signatures |
|---|---|---|---|
| `vuln2action/apache-41773-vulnerable` | HTTP 404, object not found | HTTP 401, authentication required | Unavailable |
| `vuln2action/apache-41773-patched` | HTTP 404, object not found | HTTP 401, authentication required | Unavailable |
| `vuln2action/apache-41773-verifier` | HTTP 404, object not found | HTTP 401, authentication required | Unavailable |

For each repository, requests were anonymous HTTPS GETs to `https://hub.docker.com/v2/repositories/<repository>/tags?page_size=5` and `https://registry-1.docker.io/v2/<repository>/tags/list?n=5`. Raw response bodies, selected headers, HTTP statuses and UTC retrieval timestamps are preserved in [registry_http_observations.json](image_provenance_20261218T084309Z/registry_http_observations.json). Reads were bounded, redirects disabled, and the HTTP client's environment/netrc credential discovery disabled. No credentials or bearer tokens were requested, loaded or printed, and no Docker command was used. The WWW-Authenticate header is a server challenge, not a token.

A Registry V2 authentication challenge is normal protocol behavior and does not prove a repository is private or exists. An anonymous Hub 404 likewise does not distinguish an absent namespace, access-controlled repository or historical deletion. These observations improve the earlier web-tool access limitation but still do not verify tags or image identity. No claim of image removal is made.

Unqualified Compose names default to Docker Hub name resolution: logical registry `docker.io`, V2 metadata host `registry-1.docker.io`, repository path shown above. This is a resolution convention, not evidence of actual publication. There is no explicit GHCR, private registry host, publish destination or registry override for these images in inspected source/history. The run-ID tag is unresolved; no concrete final tag was supplied. No unrelated `latest` or official-library digest was substituted.

## GitHub source/publication cross-check

The configured public project and its sole workflow were readable through anonymous GitHub REST GETs. The releases endpoint returned an empty list. Listing runs for the source commit returned one failed CI run; its jobs show Python 3.11/3.12 failure and Docker integration skipped; its Actions artifacts endpoint returned zero retained artifacts. Responses are in [github_public_observations.json](image_provenance_20261218T084309Z/github_public_observations.json) and [github_ci_artifact_observations.json](image_provenance_20261218T084309Z/github_ci_artifact_observations.json). This does not prove unpublished images or disprove an external/private build process. No GitHub workflow was triggered and no artifact was downloaded.

## Digest interpretation and trust

Registry metadata must identify its media type and exact repository/reference. A top-level OCI index or Docker manifest-list digest identifies a platform collection; its selected child digest identifies a platform-specific image manifest. A single-platform response has no separate index digest. Config/image IDs and layer digests cannot substitute for either manifest identity. Source SHA-256 and Git commit hashes belong only to source identity.

The [Distribution API](https://distribution.github.io/distribution/spec/api/) documents manifest/tag access and authentication responses. [Docker imagetools inspection](https://docs.docker.com/reference/cli/docker/buildx/imagetools/inspect/) can expose manifest/media-type/platform information and attached provenance. Merely retrieving a manifest or an unsigned provenance statement is not signature verification. A trusted chain must bind the manifest subject to the exact selected platform, source commit/files, base digest and version evidence.

No manifest was returned here, so none was hashed or marked verified. Publication time cannot be inferred from a Git commit date, HTTP Date header or image config creation field. No registry signature verification evidence is available. Owner requirements and documentation-only metadata commands are in [image_owner_evidence_requirements.md](image_owner_evidence_requirements.md).
