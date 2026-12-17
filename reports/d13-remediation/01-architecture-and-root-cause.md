# Architecture and root cause

## CAPEC flow and F-1

Both API paths use `SharedCapecService` for selection. Flask's analysis view
calls `select_for_cwes()` directly. FastAPI's analysis route calls
`analyze_cve()`, whose `_resolve_capec_full()` calls the same service and
serializes its `CapecSelection` as `capec_selection`.

`selection.results` is the ranked view: the service normalizes CWE inputs,
forms a union from canonical XML `Related_Weakness` edges, applies the
configured status policy, then scores and sorts. The optional `top_k` applies
to this ranked view.

`CapecMapping.candidates` has a separate compatibility contract. C.4.1
restored it as the complete method-independent canonical relationship pool,
lexicographically ordered like `CapecIndex.candidates_for_cwes()`. It is not
the ranked list and should not be replaced by `selection.results`. However,
its members must use the same current status policy as the selection. The
pipeline instead called the raw index, so deprecated CAPECs could leak into
the pool. This also explains why pool order intentionally differs from rank
order.

FastAPI exposes `CapecMapping.candidates` in `capec_mapping.candidates`.
Flask's public candidate list is its ranked selection view (limited for
presentation); it does not expose this separate legacy pool field. Cross-API
parity therefore means identical shared selection fields and a FastAPI pool
that matches the shared service's canonical policy-filtered pool.

## CWE normalization and F-2

`normalize_cwe_id()` already existed in `mapping/shared_capec.py`, and
`SharedCapecService.select_for_cwes()` used it to accept bare numbers,
case-insensitive `CWE-` prefixes, and surrounding whitespace. The legacy
`CapecIndex.candidates_for_cwes()` had a separate `^CWE-\\d+$` check and
did not accept bare numbers. The pipeline's two views could therefore resolve
different candidate sets for `cwe=["89"]`.

`CveRecord.cwe` is represented as `list[str]`. The shared normalizer is now
the sole CAPEC/index parsing path for string identifiers. It retains the
existing syntactic policy: `CWE-0` and `CWE-999999` normalize as identifiers,
but they do not gain a relationship unless that ID exists in the catalog.
Malformed values normalize to `None`; selection reports them in warnings.

## GUI source URL and F-3

Exploit-code URLs originate in the local technique-to-ExploitDB JSONL artifact
as `exploit_code_source_url`. `_flow_view()` copies the artifact value into
the reference-flow view. The HTML template used it directly in an `href`.
Flask/Jinja autoescape handles HTML quoting but does not make a URL scheme safe.
The direct metadata source is also rendered as text in the template.

The GUI now validates both template uses server-side through a Jinja filter.
The filter accepts absolute HTTP(S) URLs with a structurally valid hostname
and authority, and returns no value for unsupported/malformed input. The
template renders the validated value or a neutral fallback. API/reference-flow
artifact data remains unchanged.

## Minimal plan selected

1. Move the existing CWE normalizer into a dependency-light shared utility,
   preserve its import from `shared_capec.py`, and use it in the canonical
   retrieval index.
2. Factor service candidate construction/status filtering once, and expose a
   policy-aware canonical pool helper to `_resolve_capec_full()`.
3. Add a server-side HTTP(S) URL validator and use it as a Jinja filter; keep
   autoescape and external-link `rel` attributes.
4. Add isolated fixture-based CAPEC, cross-API, normalization, and rendered
   HTML regressions.

