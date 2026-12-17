# Shared CAPEC Service Migration Plan

No migration was performed in Phase C.2.

## Proposed stages

1. **Shared service implementation:** add a domain module that loads the pinned CAPEC XML, builds the canonical CWE relation index, retains status/version/hash/source-field provenance, normalizes CWE input, and returns typed candidate/selection results. Keep ranking policy explicit and configurable until approved from a development protocol.
2. **Unit tests:** cover ID validation, duplicate/dangling relationships, status handling, deterministic ranking, empty/missing inputs, source corruption, and provenance retention.
3. **Flask adapter:** replace nested relation assembly/ranking in `gui/app.py` with the shared service; keep response keys and reference flow rendering. Remove or isolate the CVE-keyed prediction override only after proving current compatibility and deciding whether it remains supported.
4. **FastAPI adapter:** have `/analysis/resolve/{cve_id}` consume the same service result while preserving response fields and workflow behavior.
5. **Cross-API contract tests:** run identical resolved records through both adapters and compare domain selection results, candidate IDs, scores, provenance and statuses before HTTP serialization.
6. **Regression:** recheck the six audited CVEs, unknown CVE, all three sample CVEs, direct EDB IDs, mapping-unavailable behavior, GUI output, and Phase B resolver/workflow behavior.
7. **Documentation:** update CAPEC selection method, source version, provenance, limitations, and API schema only after migration evidence is complete.

## Likely files

- New shared module under `src/vuln2action/` (exact package location to follow repository layering).
- `gui/app.py` and possibly `gui/templates/index.html` for adapter/rendering changes.
- `api/routes/analysis.py` and possibly `api/schemas` for additive provenance fields.
- `api/main.py` for single service construction/injection.
- New/updated CAPEC unit, Flask, FastAPI and cross-adapter tests.
- CAPEC selection/API documentation and evaluation reports.

No dataset regeneration should be needed if the pinned XML is the relation source. If normalized data migration is needed, write a new versioned artifact and keep old data intact.

## Behavior and risks

- CAPEC selection for CVE-2021-44228 may change from Flask CAPEC-136 / FastAPI CAPEC-110 to a single shared result; Shellshock and sample outputs may also move.
- Technique counts and therefore ExploitDB semantic candidate counts can change. They must not be interpreted as direct EDB matches or validated exploit evidence.
- TF-IDF scores will change if text representation, fit scope or query normalization is unified. Preserve scores as ranking signals only.
- The processed demo fixture has no full dataset manifest. A service must not assume it is the 114,560-CVE reproduction dataset.
- CAPEC status filtering may remove or annotate candidates. Current behavior includes deprecated patterns.
- The full reproduction dataset's CVE-keyed prediction override is not exercised in the local fixture; its compatibility must be inspected before removing or changing it.
- Phase B CVE resolver and NVD option are shared integration risks; avoid touching their logic except through an adapter call and regression proof.
- Direct ExploitDB matching must remain unchanged; do not merge semantic candidates into direct evidence.
- Frozen demo artifacts and checkpoints are out of scope and must remain byte-identical.

## Rollback

Use a staged source diff and retain the pre-migration files/behavior in the working tree history of the task (no destructive replacement). Roll back by reverting only the migration's newly introduced service/adapters/tests in a reviewed patch; never reset the shared working tree. Keep legacy data, mapping files, checkpoints and frozen demos unchanged so switching back does not require data recovery.
