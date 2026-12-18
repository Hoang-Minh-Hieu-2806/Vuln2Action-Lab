# Image build provenance investigation ? 2026-12-18

Final verdict: **BLOCKED_OWNER_EVIDENCE_REQUIRED**. Local build source is established for all three images; no final built artifact identity or version is established. No Docker operation, build, pull, container start, exploit, model inference or publication was performed.

## Per-image evidence table

| Image | Source | Intended version | Build source | Digest | Platform | Provenance | Verdict |
|---|---|---|---|---|---|---|---|
| `vuln2action/apache-41773-vulnerable` | This repository | Apache 2.4.49 | `labs/cve-2021-41773-apache/target/Dockerfile`, context lab directory | Unavailable | Unselected | SOURCE_VERSION_CONFIRMED; BUILD_CONFIGURATION_CONFIRMED; IMAGE_CONTENT_NOT_VERIFIED | BLOCKED_OWNER_EVIDENCE_REQUIRED |
| `vuln2action/apache-41773-patched` | This repository | Apache 2.4.51 | Same Dockerfile, different base/version arguments | Unavailable | Unselected | SOURCE_VERSION_CONFIRMED; BUILD_CONFIGURATION_CONFIRMED; IMAGE_CONTENT_NOT_VERIFIED | BLOCKED_OWNER_EVIDENCE_REQUIRED |
| `vuln2action/apache-41773-verifier` | This repository | Exact Python release unspecified | `labs/cve-2021-41773-apache/validation/Dockerfile`, context lab directory | Unavailable | Unselected | BUILD_CONFIGURATION_CONFIRMED; VERSION_UNVERIFIED; IMAGE_CONTENT_NOT_VERIFIED | BLOCKED_OWNER_EVIDENCE_REQUIRED |

None qualifies as BUILT_IMAGE_VERSION_CONFIRMED. An existing build recipe does not prove that a build happened, succeeded, or was published. A source checksum is not an image digest.

## Repository and Git evidence

Start/end branch `main`, HEAD `6989282cd3c29db61d1c71810e5433e707580a94`. The configured origin points to [this public project](https://github.com/Hoang-Minh-Hieu-2806/Vuln2Action-Lab). Its public repository metadata was accessible anonymously. Relevant local files were introduced/last changed in commit [`081d105d419b5b39cf50066460eb2a25f7d80a43`](https://github.com/Hoang-Minh-Hieu-2806/Vuln2Action-Lab/commit/081d105d419b5b39cf50066460eb2a25f7d80a43), dated 2026-12-18T12:04:50+07:00. These are source-history facts, not an image build's source revision.

Both target/verifier Dockerfiles, Compose, httpd.conf, verifier.py and labctl.py match HEAD under Git's working-tree comparison. The repository as a whole remains dirty; no clean-build claim is made. Raw working-file SHA-256 values, separate from Git blob IDs, are stored in the lock's `source_identity.source_files` and [source inventory](image_provenance_20261218T084309Z/build_source_inventory.json). Cross-platform line-ending normalization can change raw byte hashes without a semantic Git diff.

Inspected all five lab Dockerfiles, root/four lab Compose files, archived demo Compose snapshots, the only current GitHub workflow, Makefile, requirements.txt, pyproject.toml, `.env.example`, build/lifecycle scripts, lab README/configuration, relevant documentation and all locally available Git history for those paths. The other three lab Dockerfiles use mutable `python:3.12-slim` fixtures; they do not build these Apache images. Root Compose defines a network, not their image build. `.env.example` supplies no Apache/verifier base pins. No actual `.env`, Docker credentials/config, environment image values or authentication material was read.

## Exact target build chain

Compose build context is `labs/cve-2021-41773-apache/` (`context: .` relative to its Compose file). `target/Dockerfile` starts with `ARG APACHE_BASE_IMAGE` / `FROM ${APACHE_BASE_IMAGE}`. It does not download, compile or install Apache. Apache and system tools must already exist in the supplied base, whose installation method, packaging source commit, package inventory, archive/checksums and actual binary version remain unknown.

| Input | Vulnerable | Patched |
|---|---|---|
| Compose service | vulnerable | patched |
| Base argument | `APACHE_BASE_IMAGE` from `V2A_APACHE_249_BASE_IMAGE` | `APACHE_BASE_IMAGE` from `V2A_APACHE_251_BASE_IMAGE` |
| Expected version argument | `APACHE_VERSION_EXPECTED: "2.4.49"` | `APACHE_VERSION_EXPECTED: "2.4.51"` |
| Run argument / output tag | `V2A_LAB_RUN_ID` | `V2A_LAB_RUN_ID` |
| Version label | `v2a.target_version: "2.4.49"` | `v2a.target_version: "2.4.51"` |
| Build-time installation | None added; inherit Apache | None added; inherit Apache |
| Copied input | `target/httpd.conf` | Same file intentionally |

The Dockerfile runs a version-string check during a future build, prepares directories/permissions and generates a random inert canary. It then selects UID 10001 and the Apache entry point. The current check uses `grep -F` (substring matching), so it is not independent exact-version proof. Sharing a Dockerfile/configuration is intentional; the two version/base selections are different. Actual supplied base values could still coincide or be wrong: no values or build artifacts are available to establish otherwise. The existing controller restricts bases to `httpd@sha256:...` or `docker.io/library/httpd@sha256:...`; all actual base digests remain unknown.

The lab's existing `validation/labctl.py:command_up` contains an explicit local Compose build of vulnerable/patched/verifier, followed by target startup. It is reached through the dedicated runner/lab manifest under separate existing authorization. This investigation read that code only; it did not invoke the controller or runner. No push/export/registry publication step is present. The output image names are local run-tag labels, not proof that namespace repositories exist in a registry. `V2A_LAB_ATTEMPT_TOKEN` affects ownership labels/lifecycle; it is not a target Dockerfile build argument. No token value was read.

## Official Apache version references

The [Apache security advisory](https://httpd.apache.org/security/vulnerabilities_24.html) identifies 2.4.49 as affected by CVE-2021-41773, 2.4.50 as its initial fix and 2.4.51 as the fix for related incomplete-fix CVE-2021-42013. This supports the configured vulnerable/patched comparison, not a universal security claim for the patched release.

The [official archive](https://archive.apache.org/dist/httpd/) retains both source releases with checksum/signature links. Release headers for [2.4.49](https://raw.githubusercontent.com/apache/httpd/2.4.49/include/ap_release.h) and [2.4.51](https://raw.githubusercontent.com/apache/httpd/2.4.51/include/ap_release.h) declare the corresponding major/minor/patch values and non-development flag. Both headers were accessible in this phase (the earlier phase's 2.4.51 access failure is superseded). No source tarball or signature was downloaded/verified; neither archive checksum is used as a container digest.

## Verifier build chain

`validation/Dockerfile` inherits `${VERIFIER_BASE_IMAGE}`, sets `/app`, copies only `validation/verifier.py`, selects UID 10001 and starts `python`. Compose passes `V2A_VERIFIER_BASE_IMAGE`; the controller requires the official library `python` repository with an immutable digest. No value, digest, Python major/minor/patch release or OS variant is supplied. The derivative invokes no package manager, installs no system/Python packages, copies no dependency lock and imports only Python standard-library modules. Host project requirements.txt/pyproject.toml are not copied or installed in this image; they are not its dependency lock.

No third-party dependency lock is needed for the current added script itself. The inherited Python runtime and system packages still require base-image/SBOM evidence; a stdlib-only script does not make the base reproducible. Source is architecture-neutral Python, but supported image platforms and the selected platform are unknown. The target recipe requires Linux/POSIX-compatible tools/layout; host Windows does not establish container architecture.

## CI and publication evidence

Only `.github/workflows/ci.yml` is present locally and in the public workflow listing. Its last local source change is `56d4bd0abae56642412f5978ff5baebb47504d33`. Its quality jobs use Python 3.11/3.12. Its Docker job refers to `labs/cve-001`, not this Apache build; no login, build-push, push, image export, provenance/signature publication or target registry destination for these images is declared.

Public GitHub API observations: no releases; source-commit run [50229483993](https://github.com/Hoang-Minh-Hieu-2806/Vuln2Action-Lab/actions/runs/50229483993) failed in both Python quality jobs, its Docker job was skipped, and the run has zero retained Actions artifacts. No logs or binaries were downloaded. Artifact retention/deletion means absence today cannot prove that no historical build ever existed. No evidence points to another build repository or private registry, but those possibilities remain unverified rather than excluded.

## What is and is not established

- Established: local source path, recipe, version intentions, build arguments, local build controller, source commit and byte-level source inventory.
- Not established: any successful Apache image build, local Docker artifact presence (daemon not queried), public/private publication, exact final/base digest, platform, build timestamp, builder identity, signed provenance, verified binary version or image contents.
- Local-only artifacts are an intended output of the code, not an observed existing inventory. No image archive/export was identified in the inspected source/evidence; ignored/external storage was not exhaustively searched.

The compatible schema-v1 lock now separates `source_identity` from `artifact_identity`; all artifact facts remain null/IMAGE_CONTENT_NOT_VERIFIED. Existing Apache versions and explicit blocker statuses are preserved. The new static recipe checker supports these simple single-stage/local-COPY recipes and blocks unsupported syntax. Preflight now also refuses an otherwise declared-valid lock when build/source metadata is incomplete or mismatched. It does not execute build instructions or authenticate an attestation. See the registry, reproducibility and owner-evidence reports for remaining work.
