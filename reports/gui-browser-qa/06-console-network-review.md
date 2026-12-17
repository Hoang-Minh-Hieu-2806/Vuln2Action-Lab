# Browser console and network review

## Final Playwright Python rehearsal

- JavaScript console messages: 0.
- External request count: 0.
- Failed requests: one local `POST /analyze` with `net::ERR_ABORTED`, intentionally produced by C-12’s timeout cancellation; the subsequent retry succeeded with HTTP 200.
- Route interceptions: none reported as failed; C-12 used a bounded local route delay.
- CSS/JS/document requests returned 200 or cache 304. No redirects or mixed-content warnings observed.

## Playwright CLI check

The first CLI browser load, before the favicon remediation, emitted one browser-generated `GET /favicon.ico` 404. The GUI had no favicon link at that point. After adding a local SVG favicon, CLI re-open and console inspection reported zero errors/warnings. The post-fix Python harness had zero console messages and no failed requests outside the intentional C-12 cancellation.

Requests were confined to `127.0.0.1:5001`; no live NVD or other external API was called. No cookie, credential, or environment value was collected. The source-file/endpoint paragraph is masked in screenshots to avoid exposing a local filesystem path.
