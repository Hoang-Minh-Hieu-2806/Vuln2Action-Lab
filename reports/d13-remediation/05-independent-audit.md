# Independent audit

| Finding | Severity | Location | Evidence and fix status | Test coverage |
|---|---|---|---|---|
| F-1: candidate pool bypassed status policy | Medium | `SharedCapecService.candidates_for_cwes()`; `_resolve_capec_full()` | **FIXED.** Pool and selection now share candidate construction and status filtering. Pool remains canonical/lexical rather than ranked. | `test_candidate_pool_preserves_canonical_contract_and_applies_status_policy`; Flask/FastAPI policy test; C.4.1 and pipeline suites |
| F-2: candidate pool rejected CWE shorthand | Low | `utils.cwe.normalize_cwe_id()`; `CapecIndex`; shared selection | **FIXED.** Both consumers normalize through one helper; invalid forms remain invalid, and unknown numeric IDs create no edges. | normalizer/index tests; multiple/duplicate/malformed CWE test; cross-API shorthand test |
| F-3: artifact URL could reach an unsafe href | Medium | `gui.app._validated_http_url()`; Jinja `http_url` filter and source-link template | **FIXED.** Only validated absolute HTTP(S) values are clickable; unsafe/malformed values render a neutral fallback. | validator matrix plus rendered-HTML tests for valid, unsafe, missing, and non-string values |

## Additional audit checks

- The new policy helper is shared by selection and candidate-pool construction;
  filtering rules are not duplicated.
- CWE normalization is shared by selection, index parsing/building, and index
  lookup. The public import path from `mapping.shared_capec` remains usable.
- Candidate pool order remains legacy lexicographic; ranking and score
  behavior are covered by the frozen/shared CAPEC suites.
- Flask and FastAPI selections match for the same CWE input and status policy.
  FastAPI's pool field matches the service's canonical pool. Flask does not
  expose that distinct legacy field, so its ranked view is checked against
  the same shared selection.
- No dataset, checkpoint, benchmark, C.3/C.4.1 report, D.0/D.1/D.1.2 report,
  or unrelated backend file was changed by D.1.3.
- No runtime/browser claim is made. One compatibility limitation remains:
  CWE identifiers are syntactically normalized; catalog membership remains
  the authority for whether a relationship exists.

