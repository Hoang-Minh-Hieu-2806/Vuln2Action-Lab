# Image provenance verification levels

Levels are evidence claims about a **specific** service, repository, digest and selected platform. They are not a single interchangeable checklist: registry identity, build provenance, signature and software-version evidence address different questions. The current offline intake can emit only the first two levels. `NO_EVIDENCE` is a separate missing-record state.

| Level | Minimum proof | Does not prove |
|---|---|---|
| `OWNER_ASSERTED` | Valid v1 owner packet with fields that match local source/Compose intent | Registry existence, bytes served by registry, build, signature, contents or version |
| `STRUCTURE_VALIDATED` | Above plus owner-supplied top manifest bytes hash to claimed digest; media type and selected descriptor/config descriptor are internally consistent | That registry served those bytes, child/config bytes are genuine, source or binary correspondence |
| `REGISTRY_METADATA_VERIFIED` | Independent read-only retrieval of exact manifest bytes from the asserted registry/repository, verified content digest, selected child and platform/config linkage | Which source/build produced it or what software is inside |
| `BUILD_PROVENANCE_VERIFIED` | Authenticated original build record/attestation bound to final subject digest, exact source commit/files, resolved arguments, base digest/platform, builder and build ID; independently checked | Signature trust or installed software version without digest-bound evidence |
| `SIGNATURE_VERIFIED` | Cryptographic verification for that exact subject against a preselected trusted publisher identity/issuer or key fingerprint, with a saved verification result | Correct source, version or absence of compromise by itself |
| `INDEPENDENTLY_CORROBORATED` | Registry, selected platform, authenticated build provenance, trusted signature where claimed, and digest-bound software-version/base evidence corroborate each other without relying solely on owner text | Runtime reachability, vulnerability reproduction or exploit result |

The status order is a reporting vocabulary, not a rule that a signature can replace build provenance or that a registry digest proves software version. The offline service never accepts an `independent_verification` field from the owner packet and never promotes a self-reported signature result. It always reports specific missing external checks. Preflight requires `INDEPENDENTLY_CORROBORATED` for **all three** services in addition to the existing lock/source checks. It still cannot authorize execution, which remains `EXECUTION_NOT_IMPLEMENTED`.

The current public Docker Hub query returned 404 for tag listing and Registry V2 returned 401 for the unauthed challenge; neither identifies a manifest or proves deletion. No new registry query or cryptographic signature check was performed in this phase. All three current image packets are absent and therefore `NO_EVIDENCE`. The image lock's final digests, selected platforms, base digests and artifact versions remain unset.
