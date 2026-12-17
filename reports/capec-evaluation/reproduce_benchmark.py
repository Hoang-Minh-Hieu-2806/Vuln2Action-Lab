"""Recompute the read-only 21-case CAPEC TF-IDF comparison; writes only stdout."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for p in (ROOT, ROOT / "src"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))
from vuln2action.connectors.mitre import parse_capec_xml
from vuln2action.mapping import TfidfCapecSelector, capec_sort_key
from vuln2action.retrieval.capec import (
    build_capec_index,
    parse_capec_related_weaknesses,
    rank_candidates,
)

capec_path = ROOT / "data/raw/capec/capec_latest.xml"
records = parse_capec_xml(capec_path)
index = build_capec_index(parse_capec_related_weaknesses(capec_path), source=str(capec_path))
global_ranker = TfidfCapecSelector({r.capec_id: r for r in records})
cases = json.loads(
    (ROOT / "evaluation/datasets/capec_independent.json").read_text(encoding="utf-8")
)["cases"]
rows = {"flask_global": [], "fastapi_candidate": []}
for case in cases:
    candidate_ids, labels = case["candidates"], set(case["capec_label"])
    if set(candidate_ids) != set(index.candidates_for_cwes(case["cwe_ids"])):
        raise ValueError(f"candidate pool mismatch: {case['case_id']}")
    scores = global_ranker.scores(case["query"], candidate_ids)
    flask = sorted(scores, key=lambda x: (-scores[x], capec_sort_key(x)))
    fastapi = [
        x for x, _ in rank_candidates(case["query"], case["cwe_ids"], method="tfidf", index=index)
    ]
    for name, ranked in (("flask_global", flask), ("fastapi_candidate", fastapi)):
        hit = next((i for i, x in enumerate(ranked, 1) if x in labels), 0)
        rows[name].append(
            {
                "reachable": bool(labels & set(candidate_ids)),
                "top1": bool(ranked and ranked[0] in labels),
                "hit5": bool(set(ranked[:5]) & labels),
                "rr": 1 / hit if hit else 0,
            }
        )


def summary(items):
    return {
        "n": len(items),
        "top1": sum(x["top1"] for x in items),
        "top1_rate": round(sum(x["top1"] for x in items) / len(items), 4),
        "recall_at_5": round(sum(x["hit5"] for x in items) / len(items), 4),
        "mrr": round(sum(x["rr"] for x in items) / len(items), 4),
    }


result = {
    "cases": len(cases),
    "candidate_sets_match": True,
    "unreachable_labels": sum(not x["reachable"] for x in rows["flask_global"]),
    "candidate_count_mean": round(sum(len(x["candidates"]) for x in cases) / len(cases), 4),
    "metrics": {},
}
for name, items in rows.items():
    result["metrics"][name] = {
        "all": summary(items),
        "reachable": summary([x for x in items if x["reachable"]]),
    }
print(json.dumps(result, indent=2))
