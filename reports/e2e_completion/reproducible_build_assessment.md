# Reproducible build assessment ? 2026-12-18

No build was performed. Here REPRODUCIBLE means evidence supports repeatable image bytes/digests from identified inputs, not merely that a Dockerfile exists. No image meets that standard.

| Image | Classification | Evidence-backed reason |
|---|---|---|
| `vuln2action/apache-41773-vulnerable` | NOT_REPRODUCIBLE | Build generates random canary bytes; actual base/platform/build inputs also unresolved |
| `vuln2action/apache-41773-patched` | NOT_REPRODUCIBLE | Same nondeterministic canary generation; separate intended base/version but unknown actual base/platform |
| `vuln2action/apache-41773-verifier` | PARTIALLY_REPRODUCIBLE | Complete small local recipe/script exists, but exact Python base/release/platform, builder and original artifact inputs are unknown |

PARTIALLY_REPRODUCIBLE denotes an available assessable recipe with unresolved inputs, not demonstrated byte-identical reconstruction. SOURCE_UNAVAILABLE does not describe these actual recipes, though missing/unsafe/unsupported recipe inputs are tested and blocked.

## Input assessment

| Input or behavior | Targets | Verifier |
|---|---|---|
| Dockerfile and copied sources | Present, Git source history and working-byte hashes recorded | Present, same evidence method |
| Base image pin | Controller requires a digest, but actual digest/reference absent | Same; Python release/variant also absent |
| Software version | Expected Apache argument 2.4.49 / 2.4.51 | No exact release selected |
| Software installation | Inherited Apache, no derivative installation | Inherited Python, no derivative installation |
| Source archives/checksums | Not downloaded by derivative; exact base packaging/source not established | Exact Python build/base provenance unknown |
| Added packages | None declared | None; copied script is stdlib-only |
| Dependency lock | No added package-install step; inherited package inventory unresolved | Not required for the added stdlib script; base runtime/system packages still need locking/evidence |
| Build-time network | No explicit curl/wget/package-install in derivative; base acquisition may need a registry | Same |
| Random input | `/dev/urandom` generates a canary during each build | None declared |
| Run-dependent input | `V2A_LAB_RUN_ID`; run-tag references mutable | Mutable run tag; no Dockerfile run-ID argument |
| Architecture | No Compose platform; actual base platform unknown | No Compose platform; source portable but base platform unknown |
| Builder/timestamps | Builder version, normalization and build environment unrecorded | Same |

The target Dockerfile deliberately embeds random data. A digest is content-addressed, so a version or Git commit cannot predict that final image digest. Source reconstruction with a new canary would produce a different artifact even if every other input matched. Preserving the existing security-oriented canary design means preserving each original artifact's manifest/provenance is particularly important. This phase does not change canary generation, provide a deterministic canary or alter protected Dockerfiles.

Version drift could come from a wrongly supplied base, mutable tags outside the controller, absent platform selection, later base republishing, inherited packages or changing builder behavior. The current target build uses a version substring check, so source checks alone do not establish exact binary contents. The controller's official-library/digest syntax gate is useful but does not authenticate the base's software version. A Dockerfile can also be invoked outside the controller; no such invocation was performed.

## Python pin recommendation boundary

Repository compatibility evidence supports investigating the Python 3.12 family: project metadata requires >=3.11, the existing CI matrix covers 3.11/3.12, and other fixture labs declare `python:3.12-slim`. Those are compatibility signals, not proof of the verifier's historical base or a supported patch release/variant. No exact Python patch release, distro variant, architecture or digest is selected here. The owner should choose and validate a supported exact release/base variant/platform and provide its authenticated manifest and version/SBOM evidence. Do not copy a digest from another image or architecture.

## Changes and tests

The lock now records source identities, observed recipe inputs and reproducibility assessments separately from null artifact identities. The static inspector never calls Docker, reads real environment base values, installs dependencies or executes source files. It checks missing/unsafe Dockerfiles and COPY inputs, unresolved/mutable bases, missing/wrong software versions, missing Python release, required dependency locks, source/manifest binding, incomplete build metadata and unsupported recipe syntax. Index/platform checks remain in the existing image-lock validator. Preflight refuses a declared green image lock with incomplete source/build evidence.

Declared metadata completeness is not authenticated provenance, actual built-image version confirmation or a reproducibility test. Registry manifests, original build evidence and trusted source/base correspondence are still required before image identity can be approved. Final verdict remains BLOCKED_OWNER_EVIDENCE_REQUIRED.
