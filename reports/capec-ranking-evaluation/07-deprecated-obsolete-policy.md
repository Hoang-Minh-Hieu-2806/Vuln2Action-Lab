# 07 — Deprecated and Obsolete CAPEC Policy

Local CAPEC XML has 615 entries: 56 Deprecated, 1 Obsolete, and 558 with other statuses. The processed `capec.json` omits status, so status-aware policy requires raw CAPEC metadata.

Three policies were evaluated with unified TF-IDF on the same 21 cases:

| Policy | Candidate count | Verified labels removed by status filter | Coverage | Top-1 | Recall@5 | Reachable MRR |
|---|---:|---:|---:|---:|---:|---:|
| Exclude Deprecated + Obsolete | 313 total (no change in these pools) | 0 | 12/21 | 9/21 | 12/21 | 0.8750 |
| Keep and demote Deprecated + Obsolete | 313 | 0 | 12/21 | 9/21 | 12/21 | 0.8750 |
| Include all without status preference | 313 | 0 | 12/21 | 9/21 | 12/21 | 0.8750 |

All policies produce identical results because none of these benchmark candidates is Deprecated/Obsolete. Labels are 6 Stable and 15 Draft. This set cannot choose among policies. Elsewhere, exclusion would make 57 patterns unavailable; impact on real workload was not measurable with the local demo fixture.

Recommendation for C.4: keep Deprecated/Obsolete candidates eligible by default but expose and label their status. A strict mode may explicitly exclude them. Do not silently demote on the basis of this benchmark. If the product later adopts a status priority, declare it in the response and test it. Obsolete should be visibly marked; legacy references may still be useful.
