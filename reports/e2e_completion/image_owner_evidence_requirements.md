# Owner image-evidence requirements ? documentation only

**No command in this document was executed by this investigation.** These are read-only metadata instructions for the project owner, using existing tools/access. They do not authorize image acquisition/build, container execution, publication or runtime dispatch. Do not send credentials, passwords, tokens, Docker config files or raw environment dumps. If access is private, export the non-secret evidence fields through your approved registry console or existing authenticated metadata client.

Final status: BLOCKED_OWNER_EVIDENCE_REQUIRED for all three images. Use the actual registry and an existing exact tag/digest. The unqualified project names do not prove publication to Docker Hub. Do not choose `latest`, a different version or an unrelated upstream digest.

## Required evidence packet per image

| Evidence | Exact fields/material to provide |
|---|---|
| Registry location | Registry hostname, full repository path, repository visibility, exact existing tag and tag lookup time |
| Top-level manifest | Raw manifest bytes, response Content-Type and Docker-Content-Digest, independently computed SHA-256; identify OCI index/list versus single-platform image manifest |
| Platform selection | Selected `os`, `architecture`, optional `variant`; index descriptor's digest/mediaType/size and matching child manifest; selection justification |
| Single-platform identity | Raw selected child manifest and digest, config descriptor digest; config OS/architecture matching the selected descriptor |
| Publication | Registry push/publication timestamp with timezone, tag event/audit record/build link; distinguish config creation time and HTTP Date |
| Build metadata | Original build ID/invocation, builder ID/version, build start/finish timestamps, original source repo/full commit, Dockerfile path/context, exact source checksums, resolved non-secret build arguments/base references |
| Provenance/attestation | Full statement/envelope, predicate type/version, subject digest, source/material digest entries, builder identity, build definition/arguments and dependency/base material mapping |
| Signature evidence | Verifier/tool version, verification time/result, trusted publisher identity/issuer or public-key fingerprint, transparency/bundle evidence and exact subject digest; explicitly say absent if unavailable |
| Software version | Already-existing trusted build/version log or digest-bound package/SBOM evidence for Apache 2.4.49 / 2.4.51 and exact Python patch release; distinguish intended labels from verified binary/package evidence |
| Base identity | Immutable exact base repository/digest/media type/platform, base version and packaging provenance/SBOM; a base digest is not the final derivative digest |

For the verifier also identify the Python release and OS variant, inherited package inventory and supported platform. No added third-party dependencies currently require a new pip lock; if the build actually added packages, provide their complete pinned/hashed lock and match it to the source/build metadata.

## Registry-console route

In your registry's repository details, export the tag detail fields corresponding to: full image reference; digest and manifest media type; OS/architecture/variant and child digests; pushed/published timestamp; linked build; source repository/revision labels; attached provenance, SBOM, signatures and verification result. Console naming varies by provider. Supply raw JSON exports where available. An image ID, layer digest, tag screenshot, user-entered version label or source commit alone cannot satisfy manifest identity.

If no repository/tag exists, explicitly confirm whether these artifacts were ever built or published, where original build records/local exports are retained, and whether an external repository/CI was used. The current source only demonstrates a local build path. Existing local artifacts may be documented with previously recorded metadata; this document does not ask you to start a daemon, export/pull images or run containers. If no trusted final artifact exists, leave the lock blocked and propose a separately approved build/publication phase.

## Read-only registry inspection with an existing client

The following shell examples use placeholders. Replace them only with verified owner information. `docker buildx imagetools inspect` reads registry metadata rather than starting containers; it is included as documentation only and **was not run**. Do not run `imagetools create`, any build/pull/run command, or install a tool for this phase. [Official inspect documentation](https://docs.docker.com/reference/cli/docker/buildx/imagetools/inspect/).

```sh
IMAGE='ACTUAL_REGISTRY/ACTUAL_NAMESPACE/ACTUAL_REPOSITORY'
TAG='EXACT_EXISTING_TAG'
docker buildx imagetools inspect "$IMAGE:$TAG"
docker buildx imagetools inspect "$IMAGE:$TAG" --raw > top-manifest.inspect.json
```

Record the top-level Digest and MediaType. If it is an OCI index or Docker manifest list, record each `manifests[].platform.{os,architecture,variant}`, `manifests[].digest` and `manifests[].mediaType`. Select the approved platform explicitly; do not assume AMD64. Attestation descriptors with `unknown/unknown` are not runnable platform manifests. If the response is already a single-platform manifest, report index digest as NOT_APPLICABLE rather than fabricating one.

Inspect the selected child by its exact digest, taken from that index:

```sh
CHILD_DIGEST='sha256:EXACT_SELECTED_CHILD_DIGEST'
docker buildx imagetools inspect "$IMAGE@$CHILD_DIGEST" --raw > platform-manifest.inspect.json
docker buildx imagetools inspect "$IMAGE@$CHILD_DIGEST" --format '{{json .Image}}' > image-config-metadata.json
docker buildx imagetools inspect "$IMAGE:$TAG" --format '{{json .Provenance}}' > provenance.json
```

The config metadata provides OS/architecture and any source/version labels; these are claims to corroborate, not proof of the binary version. Depending on Buildx version and attestation layout, inspect attached provenance at the index or selected manifest and record exactly which subject it binds. A missing/null `.Provenance` means no exposed provenance was obtained. Do not infer that an attestation is signed simply because it is attached. [Docker's provenance fields](https://docs.docker.com/build/metadata/attestations/slsa-provenance/) include source revision, platform, materials and builder/build timestamps; richer modes may contain build arguments, so share only non-secret fields.

## Exact manifest bytes without Docker

For an anonymously accessible registry, an existing curl can save the registry's unmodified response body and headers. This is also documentation only. Do not follow authentication challenges or paste tokens here; if these requests return 401/403, use the owner console or approved existing metadata access instead.

```sh
REGISTRY_HOST='ACTUAL_REGISTRY_API_HOST'
REPOSITORY='ACTUAL_NAMESPACE/ACTUAL_REPOSITORY'
REFERENCE='EXACT_EXISTING_TAG_OR_MANIFEST_DIGEST'
ACCEPT='application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json'
curl --fail --silent --show-error   -H "Accept: $ACCEPT" -D manifest.headers -o manifest.json   "https://$REGISTRY_HOST/v2/$REPOSITORY/manifests/$REFERENCE"
sha256sum manifest.json
```

On Windows, the independent local hash command is `Get-FileHash -LiteralPath .\manifest.json -Algorithm SHA256`. Prefix its lowercase hex value with `sha256:`. Compare this exact-body hash against the registry header and the requested digest. Do not pretty-print/reserialize JSON, alter line endings or hash an error response. Client-formatted `--raw` output should not be assumed byte-identical to the registry body without checking. Repeat the manifest request with the selected child digest to establish platform identity. This reads manifests only; no layer blobs or images need to be acquired. Protocol reference: [Distribution HTTP API V2](https://distribution.github.io/distribution/spec/api/).

A manifest's `config.digest` is the image config identity, not the manifest digest; `layers[].digest` values are layer identities. For a single manifest whose platform is not available from an index, supply its config's OS/architecture via the metadata client or console, and verify that config identity against `config.digest`. Do not infer architecture from a tag or host operating system.

## Original build/source linkage

Use the original build's recorded source checkout, not today's dirty checkout, to supply the actual revision. Non-mutating Git commands for an owner-held original checkout are:

```sh
git rev-parse HEAD
git status --short
git log -1 --format='%H %aI %s' -- labs/cve-2021-41773-apache/target/Dockerfile labs/cve-2021-41773-apache/validation/Dockerfile
```

The original builder/provenance should bind these files and the effective context/arguments to the exact final manifest subject. The source's last-change commit is not necessarily the checkout used to build. Record resolved `APACHE_BASE_IMAGE`, `APACHE_VERSION_EXPECTED`, `VERIFIER_BASE_IMAGE` and non-secret run ID as applicable; do not supply tokens or unrelated environment values. Cross-check against recorded source checksums and original build logs. Evidence of the target Dockerfile's version output should show the complete version and belong to that exact build. For Python, provide already-existing authenticated base/SBOM/version evidence; do not create new runtime evidence by running an image.

## Existing signature verification, where available

If the publisher already supplies Sigstore signatures, an owner with an existing approved verifier can verify against the **expected publisher identity and issuer**, rather than accepting any signature. Documentation-only example:

```sh
cosign verify   --certificate-identity 'EXPECTED_PUBLISHER_IDENTITY'   --certificate-oidc-issuer 'EXPECTED_TRUSTED_ISSUER'   "$IMAGE@$CHILD_DIGEST"
```

For key-based signing, provide the trusted public-key fingerprint and verification result instead. No private key, password or token is needed in the evidence packet. Preserve the verified subject digest, identity, verification timestamp and bundle/transparency information. Do not disable verification checks to obtain success. [Official Sigstore verification documentation](https://docs.sigstore.dev/cosign/verifying/verify/). No signature or attestation verification was performed in this phase.

## Approval boundary

Provide evidence or confirm that it does not exist. No secret-sharing request is made. The owner must select the verifier's exact Python release/variant and all three platforms, authenticate final/base image correspondence and review immutable references. A future build, publication, acquisition, deterministic-canary design change or runtime verification would be a separate authorized phase. Execution remains EXECUTION_NOT_IMPLEMENTED.
