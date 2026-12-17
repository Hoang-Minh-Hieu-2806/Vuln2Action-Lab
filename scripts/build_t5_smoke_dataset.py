"""Build a small, reproducible T5 smoke dataset from the CAPEC benchmark.

This is for validating the local train/evaluate plumbing only. It is not a
paper-scale training split and must not be used as a scientific result.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
for _entry in (_ROOT, _ROOT / "src"):
    if str(_entry) not in sys.path:
        sys.path.insert(0, str(_entry))

from vuln2action.connectors.mitre import parse_capec_xml
from vuln2action.domain import CveRecord
from vuln2action.generation.flow_dataset import build_flow_row
from vuln2action.utils.filesystem import resolve_path, write_json, write_jsonl


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--benchmark", default="evaluation/datasets/capec_benchmark.json")
    parser.add_argument("--capec", default="data/raw/capec/capec_latest.xml")
    parser.add_argument("--out", default="data/external/t5_smoke_dataset")
    parser.add_argument("--limit", type=int, default=24)
    args = parser.parse_args(argv)
    if args.limit < 4:
        parser.error("--limit must be at least 4")

    benchmark = json.loads(resolve_path(args.benchmark).read_text(encoding="utf-8"))
    capecs = {record.capec_id: record for record in parse_capec_xml(resolve_path(args.capec))}
    rows: list[dict[str, object]] = []
    for case in benchmark["cases"]:
        candidates = [capec_id for capec_id in case["candidates"] if capec_id in capecs]
        if not candidates:
            continue
        cve = CveRecord(
            cve_id=case["cve_id"],
            description=case["query"],
            cwe=case.get("cwe_ids", []),
        )
        row = build_flow_row(cve, capecs[candidates[0]], "train")
        rows.append(row)
        if len(rows) >= args.limit:
            break

    if len(rows) < 4:
        parser.error("fewer than four benchmark cases have a CAPEC execution flow")
    split_at = max(2, int(len(rows) * 0.8))
    train = [dict(row, split="train") for row in rows[:split_at]]
    validation = [dict(row, split="validation") for row in rows[split_at:]]
    output = resolve_path(args.out)
    write_jsonl(output / "flow_dataset.jsonl", train + validation)
    write_jsonl(output / "flow_train.jsonl", train)
    write_jsonl(output / "flow_validation.jsonl", validation)
    write_json(
        output / "flow_stats.json",
        {
            "status": "SMOKE_ONLY",
            "scientific_use": False,
            "rows": len(rows),
            "train": len(train),
            "validation": len(validation),
            "unique_capec": len({row["capec_id"] for row in rows}),
            "source": str(resolve_path(args.benchmark)),
        },
    )
    print(f"wrote smoke dataset: rows={len(rows)} train={len(train)} validation={len(validation)}")
    print(f"output={output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
