# CAPEC Selector Algorithm Audit

Audit date: 2026-12-16. Runtime and data were inspected read-only. Details below describe the actual six-case requests made to both local APIs.

## Flask path (`gui/app.py:create_app` / nested `analyze`)

1. Resolves the CVE using the existing `CveResolver`; the CVE record supplies the source-assigned CWE IDs and description.
2. Iterates all processed CAPEC records and builds edges where input CWE is in `CapecRecord.related_cwe_ids`.
3. Also loads CVE-keyed candidate rows, but the current three-row demo fixture lacks `cwe_id`, so `_load_candidate_cwes` skips those rows. In a full dataset, rows are merged as candidate evidence.
4. Sorts candidate IDs with numeric `capec_sort_key`.
5. Scores the description with `TfidfCapecSelector`, whose vectorizer is fit once over the entire processed CAPEC catalog at app construction; candidate IDs restrict the scored subset. Text is `name + description` (no CAPEC ID, no extra name boost); query text is passed as-is.
6. Sorts by descending cosine, then numeric CAPEC ID. Selects the first positive score; if all scores are zero, selected CAPEC is unavailable.
7. A CVE-keyed precomputed prediction can override the TF-IDF selection if its ID is within the same candidate set. For all six audited CVEs, observed `method` remained TF-IDF, so no prediction override was applied.
8. Emits candidate evidence with source labels; only the top 12 ranked details are shown in the GUI response. The selected CAPEC flow provides free-text execution techniques for the ExploitDB precomputed semantic lookup.

## FastAPI path (`/analysis/resolve/{cve_id}` → `analyze_cve` → `resolve_capec`)

1. Uses the same resolver/provider record and source-assigned CWE IDs.
2. `default_capec_index()` loads `data/raw/capec/capec_latest.xml`; `parse_capec_related_weaknesses` reads CAPEC `Related_Weakness` elements and normalizes IDs.
3. `CapecIndex.candidates_for_cwes` unions direct relations for normalized, valid input CWEs. IDs are sorted lexicographically.
4. `rank_candidates` applies `split_camel_case` to the description. `tfidf_cosine_scores` fits a new TF-IDF vectorizer to only the current candidate CAPEC texts per request. CAPEC text includes ID and a boosted name (name is repeated twice before searchable text, where name appears again).
5. Positive cosine scores are sorted descending with lexical CAPEC-ID tie-break. The best is selected; all-zero/no candidate yields `None`.
6. The response contains the CAPEC mapping and selected CAPEC ID; its execution-flow technique texts are read from the processed `capec.json`, then sent to the same ExploitDB precomputed semantic lookup.

## Root cause of divergent candidate counts

The two selectors have identical candidate ID sets for the six checked cases whenever candidates exist. Relationship source is not the source of 18 versus 6. The ranking implementations differ in:

- TF-IDF fit scope: all CAPECs (Flask) versus only this CVE's candidates (FastAPI).
- CAPEC document representation: name+description (Flask) versus CAPEC ID plus triply represented name and description (FastAPI).
- Query preprocessing: raw description (Flask) versus camel-case splitting (FastAPI).
- Tie-break: numeric CAPEC ordering (Flask) versus lexical string ordering (FastAPI).
- Flask also supports an in-pool CVE-keyed precomputed prediction override, absent from FastAPI; it did not affect these six observations.

The different fit scope and text/query preprocessing jointly cause selected CAPEC differences. The audit did not attribute the result to any one factor; that requires a controlled ablation. No hidden top-k setting controls the final selection: both endpoints select one CAPEC; Flask displays at most 12 scored candidates and FastAPI retains all positive ranked candidates in the mapping object.

## Six CVE traces

All listed candidate relationships are direct CWE-to-CAPEC links from the matching MITRE source fields. Candidate presence does not validate semantic relevance to the CVE. Similarity counts below are downstream precomputed technique-to-EDB rows (3 per technique), not CVE-to-EDB matches.

| CVE | Resolved CWE | Shared CAPEC candidate IDs | Flask selection (score) | FastAPI selection (score) | Downstream semantic rows |
|---|---|---|---|---|---:|
| CVE-2021-44228 | CWE-20, CWE-400, CWE-502, CWE-917 | CAPEC-3, 7, 8, 9, 10, 13, 14, 22, 23, 24, 28, 31, 42, 43, 45, 46, 47, 52, 53, 63, 64, 67, 71, 72, 73, 78, 79, 80, 81, 83, 85, 88, 101, 104, 108, 109, 110, 120, 135, 136, 147, 153, 182, 209, 227, 230, 231, 250, 261, 267, 473, 492, 586, 588, 664 (55) | CAPEC-136 (.074552) | CAPEC-110 (.118505) | 18 / 6 |
| CVE-2017-5638 | CWE-755 | none | unavailable | unavailable | CAPEC_UNAVAILABLE / 0 |
| CVE-2014-6271 | CWE-78 | CAPEC-6, 15, 43, 88, 108 (5) | CAPEC-88 (.045335) | CAPEC-88 (.176618) | 24 / 24 |
| CVE-2024-0001 (sample) | CWE-79 | CAPEC-63, 85, 209, 588, 591, 592 (6) | CAPEC-591 (.230889) | CAPEC-591 (.275864) | 30 / 30 |
| CVE-2024-0002 (sample) | CWE-89 | CAPEC-7, 66, 108, 109, 110, 470 (6) | CAPEC-7 (.178313) | CAPEC-66 (.253263) | 39 / 33 |
| CVE-2024-0003 (sample) | CWE-22 | CAPEC-64, 76, 78, 79, 126 (5) | CAPEC-126 (.152578) | CAPEC-126 (.299827) | 9 / 9 |

For the Log4Shell selected CAPECs, CAPEC-136 contains six unique technique texts (18 precomputed candidates), while CAPEC-110 contains two (6). Shellshock CAPEC-88 has eight technique texts (24). The sample CAPEC selections have 10, 13/11, and 3 technique texts respectively.

## Provenance and fallback gaps

- The processed catalog and runtime index carry no CAPEC status in their domain model; Deprecated/Obsolete entries can be selected.
- Flask relation evidence says whether an edge came from `related_cwe_ids` or candidate rows, but the aggregate candidate row does not preserve exact source snapshot/version or original XML field.
- FastAPI reports the index source path but does not expose per-candidate source version/hash or relationship provenance in the mapping schema.
- Ranking scores are TF-IDF cosine scores, not confidence probabilities.
- Missing CAPEC file or no candidates degrades to an unavailable CAPEC mapping; unknown/invalid CWE IDs are ignored by the index. Flask app construction requires the processed dataset and has no raw XML fallback.
- Technique mapping is exact string-key lookup over precomputed rows; no Word2Vec model inference occurs per request.
