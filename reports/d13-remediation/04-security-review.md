# Security review

## Source URL boundary

The HTML template no longer places artifact-supplied `source_url` values
directly in an `href`. The server-side filter checks type, surrounding and
embedded whitespace/control characters, backslashes, HTTP(S) scheme,
authority, hostname, credentials, port, IDNA/domain labels, and IPv6 syntax.
It rejects `javascript:`, `data:`, `vbscript:`, `file:`, protocol-relative,
relative, malformed, empty, and non-string values.

The actual rendered-HTML tests parse anchor attributes. Valid HTTP/HTTPS URLs
with query, fragment, percent-encoded paths, uppercase scheme, and IPv6 remain
clickable with `rel="noopener noreferrer"`. Invalid inputs produce no
unsafe `href` and display a neutral fallback. Jinja autoescape is unchanged.

## PoC and provenance

The template continues to withhold raw PoC snippets. Rendered HTML tests
assert the secret fixture snippet is absent. Raw artifact/reference-flow data
is not mutated; the GUI changes only the presentation URL used by the HTML
template.

## Other security boundaries

- No shell execution, exploit/PoC execution, network lookup, external
  download, or T5 inference was added or run.
- No API response field was added for URL validation; the validation is a
  template filter.
- `is_verified_exploit` remains false in existing ExploitDB code.
- Ranking policy remains `UNDECIDED`; scores remain ranking/similarity
  values, not probabilities.
- No browser verification is claimed. Validation used Flask's test client,
  rendered HTML parsing, source review, and static checks.

