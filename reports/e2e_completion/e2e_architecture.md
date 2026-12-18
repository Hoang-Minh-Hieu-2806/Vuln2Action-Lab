# E2E architecture and implemented boundaries

```mermaid
flowchart LR
  A[Local CVE resolution] --> B[Resume6 manifest + hash gate]
  B --> C[RAM and local-only gate]
  C --> D[T5 generate once]
  D --> E[Raw output + parsed workflow]
  E --> F[Structural validation]
  E --> G[ExploitDB direct metadata + semantic candidates]
  G --> H[Human mapping review: append-only]
  F --> I[Static lab preflight]
  H --> I
  I -->|Image identity missing| J[LAB_IMAGE_UNVERIFIED]
  I -->|Incomplete workflow| K[INCONCLUSIVE]
  I -->|Potential future eligibility| L[Await explicit action mapping + approval]
  D --> M[Run-scoped evidence + SHA-256]
  F --> M
  G --> M
  H --> N[Human feedback event]
  N --> O[Not exported to training]
  L -. future reviewed fixed adapter .-> P[Isolated lab runtime]
  P -. future actual observations .-> Q[Dual-target verification + cleanup]
```

## Run sequence implemented

1. The local resolver identifies a non-fixture CVE record; external network resolution is disabled for this E2E path.
2. The configured provider must be T5, local-only, point to an explicit checkpoint, and pass strict Resume6 manifest/size/hash/config/tokenizer checks.
3. Available RAM is checked before the provider is called. Current host memory was below the configured 4 GiB threshold.
4. The provider is called once. Raw decoded output and generation metadata are retained. The loaded weight hash must match the verified Resume6 hash.
5. Structural validation reports present/missing phases and review warnings; it does not assert semantic correctness.
6. ExploitDB exact CVE associations and precomputed semantic candidates remain separate and are explicitly labelled. Neither is automatically verified.
7. A human can store mapping review and workflow feedback events in unique, hashed files. Existing run artifacts are not rewritten. Feedback is not automatically exported or used for training.
8. The selected lab manifest must match the CVE. Static preflight checks its Compose configuration without starting Docker. The checked-in Apache lab is `LAB_IMAGE_UNVERIFIED` because all three service images use mutable run-scoped local tags and no verified final image digests are supplied.
9. E2E orchestration ends as `INCONCLUSIVE` or `AWAITING_MAPPING_REVIEW`. The approval endpoint still returns HTTP 409. No executable plan is produced.

## Deliberate non-capabilities

- Free-form T5 text is never interpreted as shell input or an action identifier.
- There is no reviewed fixed adapter from workflow prose to a finite lab operation set.
- Static configuration inspection is not runtime network/isolation validation.
- No Docker command, HTTP request, container lifecycle, lab verifier, or exploit action ran in this task.
- No reproduction verdict can be `REPRODUCED` based on generated text, candidate mapping, or a simulated executor result.
- Feedback records do not form a training dataset and do not trigger training.
