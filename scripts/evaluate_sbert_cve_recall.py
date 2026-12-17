"""Evaluate SBERT technique -> ExploitDB retrieval on CVE-linked metadata.

The label is conservative: an ExploitDB entry is relevant only when its
metadata contains the row's CVE id. Cases without any linked ExploitDB entry
are reported separately and never counted as misses.
"""

from __future__ import annotations

import argparse
import statistics
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[1]
for _entry in (_ROOT, _ROOT / "src"):
    if str(_entry) not in sys.path:
        sys.path.insert(0, str(_entry))

from vuln2action.domain import ExploitRecord
from vuln2action.mapping.exploit import SbertExploitMapper
from vuln2action.utils.filesystem import read_jsonl, resolve_path, write_json


def _techniques(rows: list[dict[str, Any]]) -> dict[str, set[str]]:
    by_cve: dict[str, set[str]] = defaultdict(set)
    for row in rows:
        for phase in row["phases"]:
            for step in phase["steps"]:
                by_cve[row["cve_id"]].update(
                    technique for technique in step["techniques"] if technique.strip()
                )
    return by_cve


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--flow-dataset", default="data/external/t5_smoke_dataset")
    parser.add_argument("--exploitdb", default="data/external/exploitdb_full_metadata.jsonl")
    parser.add_argument("--out", default="data/external/sbert_cve_recall.json")
    parser.add_argument("--model-name", default="sentence-transformers/all-MiniLM-L6-v2")
    parser.add_argument("--threshold", type=float, default=0.5)
    parser.add_argument("--batch-size", type=int, default=128)
    parser.add_argument("--device", default="cpu")
    args = parser.parse_args(argv)

    rows = list(read_jsonl(resolve_path(args.flow_dataset) / "flow_dataset.jsonl"))
    exploits = [
        ExploitRecord.model_validate(row) for row in read_jsonl(resolve_path(args.exploitdb))
    ]
    by_cve: dict[str, set[str]] = defaultdict(set)
    for exploit in exploits:
        for cve_id in exploit.cve_ids:
            by_cve[cve_id].add(exploit.exploit_id)

    techniques_by_cve = _techniques(rows)
    mapper = SbertExploitMapper(
        exploits,
        model_name=args.model_name,
        threshold=args.threshold,
        batch_size=args.batch_size,
        device=args.device,
    )
    mapping = mapper.map_many(
        technique for techniques in techniques_by_cve.values() for technique in techniques
    )

    evaluated = 0
    covered = 0
    hits = 0
    case_rows: list[dict[str, object]] = []
    for cve_id, techniques in sorted(techniques_by_cve.items()):
        relevant = by_cve.get(cve_id, set())
        if not relevant:
            continue
        evaluated += 1
        predictions = [mapping.get(technique) for technique in sorted(techniques)]
        predictions = [prediction for prediction in predictions if prediction is not None]
        if predictions:
            covered += 1
        case_hits = sum(prediction.exploit_id in relevant for prediction in predictions)
        hits += case_hits
        case_rows.append(
            {
                "cve_id": cve_id,
                "relevant_exploits": len(relevant),
                "techniques": len(techniques),
                "mapped_techniques": len(predictions),
                "top1_hits": case_hits,
            }
        )

    mapped_scores = [match.score for match in mapping.values()]
    report = {
        "status": "COMPLETE",
        "protocol": "CVE-linked ExploitDB metadata; no source execution",
        "model_name": args.model_name,
        "threshold": args.threshold,
        "flow_rows": len(rows),
        "cves_with_techniques": len(techniques_by_cve),
        "cves_with_relevant_exploit": evaluated,
        "cves_with_any_mapping": covered,
        "coverage": covered / evaluated if evaluated else 0.0,
        "top1_technique_hit_rate": hits / sum(row["mapped_techniques"] for row in case_rows)
        if case_rows and sum(row["mapped_techniques"] for row in case_rows)
        else 0.0,
        "mapping_count": len(mapping),
        "mean_cosine": statistics.mean(mapped_scores) if mapped_scores else 0.0,
        "cases": case_rows,
    }
    output = write_json(resolve_path(args.out), report)
    print(f"evaluated={evaluated} coverage={report['coverage']:.2%}")
    print(f"top1_technique_hit_rate={report['top1_technique_hit_rate']:.2%}")
    print(f"wrote {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
