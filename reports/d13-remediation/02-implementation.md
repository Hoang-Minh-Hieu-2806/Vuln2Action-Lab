# Implementation

## CAPEC candidate pool

- Added `SharedCapecService.candidates_for_cwes()` for the canonical CWE
  relationship pool.
- Candidate ID construction and deprecated/obsolete exclusion now live in
  one service helper used by both selection and the pool.
- The pool retains its legacy lexicographic order and deduplicated canonical
  edges. Ranked result ordering, score values, ranker choice, and
  `CapecMapping.ranked` are unchanged.
- `_resolve_capec_full()` now obtains the pool from the same service/policy.

The pool and `selection.results` remain distinct contracts: pool order is
canonical and method-independent; selection order is ranker-specific. Their
membership uses the same status-filtered relationship universe.

## CWE normalization

- Added `utils/cwe.py` as the common string normalizer.
- Kept `normalize_cwe_id` available from `mapping.shared_capec` through its
  imported module symbol, preserving existing callers.
- Shared selection, CAPEC XML parsing, index construction, and index lookup
  now use that normalizer. Invalid and non-string values do not become valid
  CWE IDs; unknown numeric IDs yield no fabricated relationship.

## GUI source links

- Added a server-side URL validator and registered it as the Jinja
  `http_url` filter.
- It accepts absolute HTTP/HTTPS URLs only; rejects whitespace/control
  characters, backslashes, userinfo, malformed ports/hosts, unsupported
  schemes, missing hosts, and non-string values.
- The PoC reference link uses only the filtered value and retains
  `rel="noopener noreferrer"`. Invalid values show “Source link unavailable”.
- The textual direct-metadata source uses the same validation. Jinja
  autoescape remains enabled; no `safe`, `Markup`, or client-side HTML
  injection was added.
- Non-string URL values remain in the raw reference-flow artifact view. The
  string-typed evidence-bundle view serializes only non-string values as JSON
  so malformed metadata cannot crash GUI rendering.

## Files changed by D.1.3

- `src/vuln2action/utils/cwe.py` (new)
- `src/vuln2action/mapping/shared_capec.py`
- `src/vuln2action/retrieval/capec.py`
- `src/vuln2action/pipeline/analyze.py`
- `gui/app.py`
- `gui/templates/index.html` (already dirty before this phase; only the
  source URL rendering lines were added by D.1.3)
- `tests/unit/test_d13_remediation.py` (new)
- `reports/d13-remediation/` (new additive evidence and reports)

