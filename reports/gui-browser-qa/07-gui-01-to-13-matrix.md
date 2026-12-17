# GUI-01 through GUI-13 verification matrix

Historical issue titles are preserved from the D.0 report. Verdicts identify the evidence class; source or test-client evidence is not promoted to browser evidence.

| ID | Historical issue | D.2 verdict | Evidence and limitation |
|---|---|---|---|
| GUI-01 | Static direct/semantic labels independent of status | VERIFIED_IN_BROWSER | C-02 shows direct `MATCHED` as metadata-only; C-04 shows `NO_MATCH`; C-03 CAPEC unavailable state. No result is mislabeled as an exploit. |
| GUI-02 | Description-only presented like CVE information; unverified warning missing | VERIFIED_IN_BROWSER | C-07 shows `UNVERIFIED DESCRIPTION`, no CVE ID, and disclaimed ranking output. |
| GUI-03 | Fake sample CVEs used as examples without clear marking | VERIFIED_IN_BROWSER | C-09 shows `SAMPLE / FAKE DATA` prominently; not called a real record. |
| GUI-04 | Default T5 checkpoint auto-load / contradictory help | VERIFIED_IN_BROWSER | Reference-only UI C-08 and server health show no checkpoint, generator unavailable, no generated flow. Startup/config inspection supports no load. |
| GUI-05 | Loading/timeout/input preservation/score wording | VERIFIED_IN_BROWSER | C-02 score disclaimer; C-11 loading and duplicate gate; C-12 timeout, input retention and retry. |
| GUI-06 | Raw PoC source/snippet could appear in GUI | VERIFIED_IN_BROWSER | C-10 inert snippet sentinel absent in browser text; source URL fixture only; footer states snippets withheld. No code was executed. |
| GUI-07 | Corrupted arrows/em dash output | VERIFIED_IN_BROWSER | C-02/C-03 screenshots show rendered Unicode arrows and result text. |
| GUI-08 | Responsive/long-text overflow | VERIFIED_IN_BROWSER | Reproduced 634px overflow at 390px, fixed, and re-tested 4 viewport sizes with no horizontal overflow. |
| GUI-09 | Description-only direct mapping reports `INVALID_CVE` | VERIFIED_IN_BROWSER | C-07 displays `NOT_APPLICABLE`, not invalid-CVE status. |
| GUI-10 | Contradictory generation fallback when CAPEC absent | VERIFIED_IN_BROWSER | C-03 screenshot says no generated flow and no CAPEC reference flow exists; no misleading “flow below” presented. |
| GUI-11 | Dormant Word2Vec prediction artifact branch may mismatch selected/candidate ranking | NOT_TESTED | Local health reports zero prediction records; branch cannot be exercised without artifact creation, which was out of scope. C-07 description-only workflow was observed but does not validate this branch. |
| GUI-12 | Semantic `DATA_ERROR` message could look like model unavailable | VERIFIED_IN_TEST_CLIENT_ONLY | The focused test `test_semantic_data_error_message_is_specific` ran in the 375-test suite. No corrupt real artifact was introduced and browser state was not forced. |
| GUI-13 | Basic accessibility gaps | VERIFIED_IN_BROWSER | Title, labels, skip link, first keyboard focus, focus outline and live states observed; existing tests verify alert/live-region hooks. No screen reader or full WCAG review. |

No item is marked browser-verified solely from source inspection. GUI-11 remains explicitly unverified.
