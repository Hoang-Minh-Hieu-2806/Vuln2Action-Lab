from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[1]
for _entry in (_ROOT, _ROOT / "src"):
    if str(_entry) not in sys.path:
        sys.path.insert(0, str(_entry))

from vuln2action.domain import CveRecord
from vuln2action.generation import RuleBasedGenerator


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _workflow_text(workflow: Any) -> str:
    lines = [f"{workflow.cve_id} rule_based workflow"]
    for step in workflow.steps:
        lines.append(f"{step.id}: {step.action} — {step.detail}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", default="data/external/t8_dataset/flow_validation.jsonl")
    parser.add_argument(
        "--output-dir", default="artifacts/human-eval/candidate-rule-based-20261201"
    )
    parser.add_argument("--cases", type=int, default=20)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)

    source = Path(args.dataset)
    if not source.is_file():
        parser.error(f"dataset not found: {source}")
    if args.cases < 1:
        parser.error("--cases must be positive")

    rows = [
        json.loads(line) for line in source.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    eligible = [row for row in rows if row.get("cve_id") and row.get("input")]
    if len(eligible) < args.cases:
        parser.error(f"only {len(eligible)} eligible rows, need {args.cases}")

    selected = random.Random(args.seed).sample(eligible, args.cases)
    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)

    generator = RuleBasedGenerator()
    cases: list[dict[str, Any]] = []
    scores: list[dict[str, Any]] = []
    reviewer_blocks: list[str] = []
    reference_blocks: list[str] = []

    for index, row in enumerate(selected, start=1):
        cve = CveRecord(
            cve_id=str(row["cve_id"]),
            description=str(row["input"]),
            cwe=[cwe for cwe in (row.get("cwe_ids") or [])],
        )
        workflow = generator.generate(cve, [])
        text = _workflow_text(workflow)
        cases.append(
            {
                "case_id": index,
                "cve_id": cve.cve_id,
                "description": cve.description,
                "provider": generator.name,
                "checkpoint_id": None,
                "workflow": text,
            }
        )
        scores.append(
            {
                "case_id": index,
                "cve_id": cve.cve_id,
                "provider": generator.name,
                "checkpoint_id": None,
                "dataset_sha256": _sha256(source),
                "splits_sha256": None,
                "workflow": text,
                "scores": {"correctness": None, "completeness": None, "clarity": None},
                "flags": {"correctness": None, "completeness": None, "clarity": None},
                "comment": None,
                "reviewer_role": "advisor, 1 person",
                "reviewed_at": None,
            }
        )
        reviewer_blocks.append(
            f"## Case {index} of {args.cases}\n\nCVE id: {cve.cve_id}\n\n"
            f"NVD description:\n\n{cve.description}\n\nGenerated workflow:\n\n{text}\n\n"
            "| Criterion | 1 | 2 | 3 | 4 | 5 | Insufficient information | Not applicable | Cannot assess |\n"
            "|---|---|---|---|---|---|---|---|---|\n"
            "| Correctness |   |   |   |   |   |                          |                |               |\n"
            "| Completeness |   |   |   |   |   |                          |                |               |\n"
            "| Clarity |   |   |   |   |   |                          |                |               |\n"
        )
        reference_blocks.append(
            f"### Case {index} — {cve.cve_id}\n\n"
            f"Selected CAPEC: {row.get('capec_id', '')} {row.get('capec_name', '')}\n\n"
            f"Reference flow:\n\n{row.get('target', '')}\n"
        )

    cases_path = out / "cases.jsonl"
    scores_path = out / "scores.jsonl"
    cases_path.write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in cases), encoding="utf-8"
    )
    scores_path.write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in scores), encoding="utf-8"
    )
    (out / "reviewer_packet.md").write_text(
        "# Human evaluation reviewer packet — candidate local sample\n\n"
        "Status: AWAITING REVIEWER. No scores are filled. Reviewer: 1 advisor, not three experts.\n"
        "Do not run any workflow. This is not a reproduction of the paper's Table 6.\n\n"
        + "\n\n".join(reviewer_blocks)
        + "\n",
        encoding="utf-8",
    )
    (out / "reference_material.md").write_text(
        "# Reference material — open after scoring each case\n\n"
        + "\n\n".join(reference_blocks)
        + "\n",
        encoding="utf-8",
    )
    provenance = {
        "status": "candidate-unverified-against-authoritative-splits",
        "source_dataset": str(source),
        "source_sha256": _sha256(source),
        "seed": args.seed,
        "case_count": args.cases,
        "provider": generator.name,
        "checkpoint_id": None,
        "generation": "deterministic rule-based workflow text from real CVE descriptions",
        "authoritative_split_available": False,
        "scores_filled": False,
        "advisor_reviewed": False,
    }
    _write_json(out / "provenance.json", provenance)
    files = sorted(
        path for path in out.iterdir() if path.is_file() and path.name != "manifest.json"
    )
    manifest = {
        "run_id": out.name,
        "status": "AWAITING REVIEWER",
        "files": {path.name: _sha256(path) for path in files},
    }
    _write_json(out / "manifest.json", manifest)
    print(f"cases={args.cases} status=AWAITING_REVIEWER out={out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
