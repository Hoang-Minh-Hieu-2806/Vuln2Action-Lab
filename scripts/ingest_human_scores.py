"""Validate completed human-review sheets without inventing or changing scores."""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from itertools import combinations
from pathlib import Path
from statistics import mean
from typing import Any

CASE_IDS = {f"P{index:02d}" for index in range(1, 21)}
CRITERIA = ("correctness", "completeness", "clarity", "technical_consistency")
REQUIRED = {
    "reviewer_id",
    "case_id",
    "insufficient_information",
    "technically_incorrect",
}
for _criterion in CRITERIA:
    REQUIRED.update({_criterion + "_1_to_5", _criterion + "_cannot_assess"})


def _boolean(value: str, field: str, row_number: int) -> bool:
    normalized = value.strip().lower()
    if normalized in {"true", "1", "yes"}:
        return True
    if normalized in {"false", "0", "no", ""}:
        return False
    raise ValueError(f"row {row_number}: {field} must be a boolean value")


def validate_sheet(path: Path) -> tuple[str, dict[str, dict[str, Any]]]:
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames is None or REQUIRED - set(reader.fieldnames):
            missing = sorted(REQUIRED - set(reader.fieldnames or []))
            raise ValueError(f"{path}: missing columns {missing}")
        raw_rows = list(reader)
    rows = [row for row in raw_rows if (row.get("case_id") or "").strip()]
    ids = [row["case_id"].strip() for row in rows]
    if len(rows) != 20 or set(ids) != CASE_IDS or len(set(ids)) != 20:
        raise ValueError(f"{path}: expected exactly one row for each P01-P20")
    reviewers = {row["reviewer_id"].strip() for row in rows if row["reviewer_id"].strip()}
    if len(reviewers) != 1:
        raise ValueError(f"{path}: reviewer_id must be present and identical on all rows")
    reviewer_id = next(iter(reviewers))

    validated: dict[str, dict[str, Any]] = {}
    for row_number, row in enumerate(rows, start=2):
        case_id = row["case_id"].strip()
        item: dict[str, Any] = {
            "insufficient_information": _boolean(
                row.get("insufficient_information", ""), "insufficient_information", row_number
            ),
            "technically_incorrect": _boolean(
                row.get("technically_incorrect", ""), "technically_incorrect", row_number
            ),
        }
        for criterion in CRITERIA:
            flag = _boolean(
                row.get(criterion + "_cannot_assess", ""),
                criterion + "_cannot_assess",
                row_number,
            )
            raw_score = (row.get(criterion + "_1_to_5") or "").strip()
            if flag and raw_score:
                raise ValueError(
                    f"{path} row {row_number}: cannot-assess cannot have a numeric score"
                )
            if not flag and not raw_score:
                raise ValueError(
                    f"{path} row {row_number}: missing {criterion} score or cannot-assess flag"
                )
            if raw_score:
                try:
                    score = int(raw_score)
                except ValueError as exc:
                    raise ValueError(
                        f"{path} row {row_number}: {criterion} score must be 1-5"
                    ) from exc
                if score not in range(1, 6):
                    raise ValueError(f"{path} row {row_number}: {criterion} score must be 1-5")
                item[criterion] = score
            else:
                item[criterion] = None
        validated[case_id] = item
    return reviewer_id, validated


def cohen_kappa(left: list[int], right: list[int]) -> dict[str, float | int] | None:
    if len(left) != len(right) or not left:
        return None
    observed = sum(a == b for a, b in zip(left, right, strict=True)) / len(left)
    left_counts, right_counts = Counter(left), Counter(right)
    categories = set(left_counts) | set(right_counts)
    expected = sum(
        (left_counts[category] / len(left)) * (right_counts[category] / len(right))
        for category in categories
    )
    kappa = (
        1.0
        if expected == 1.0 and observed == 1.0
        else (0.0 if expected == 1.0 else (observed - expected) / (1.0 - expected))
    )
    return {"n_common_cases": len(left), "observed_agreement": observed, "cohen_kappa": kappa}


def summarize_sheets(sheets: dict[str, dict[str, dict[str, Any]]]) -> dict[str, Any]:
    reviewers: dict[str, Any] = {}
    for reviewer_id, cases in sorted(sheets.items()):
        criteria = {}
        for criterion in CRITERIA:
            scores = [case[criterion] for case in cases.values() if case[criterion] is not None]
            criteria[criterion] = {
                "n_scored": len(scores),
                "n_cannot_assess": 20 - len(scores),
                "mean_1_to_5": mean(scores) if scores else None,
            }
            if criterion == "correctness":
                criteria[criterion]["normalized_rating_percent"] = (
                    mean(scores) / 5 * 100 if scores else None
                )
        reviewers[reviewer_id] = {
            "cases": 20,
            "criteria": criteria,
            "insufficient_information_flags": sum(
                case["insufficient_information"] for case in cases.values()
            ),
            "technically_incorrect_flags": sum(
                case["technically_incorrect"] for case in cases.values()
            ),
        }

    agreement = []
    overall = {}
    for criterion in CRITERIA:
        scores = [
            case[criterion]
            for cases in sheets.values()
            for case in cases.values()
            if case[criterion] is not None
        ]
        overall[criterion] = {
            "n_scored": len(scores),
            "n_cannot_assess": len(sheets) * 20 - len(scores),
            "mean_1_to_5": mean(scores) if scores else None,
        }
        if criterion == "correctness":
            overall[criterion]["normalized_rating_percent"] = (
                mean(scores) / 5 * 100 if scores else None
            )
    if len(sheets) >= 2:
        for left_id, right_id in combinations(sorted(sheets), 2):
            common = [
                case_id
                for case_id in sorted(CASE_IDS)
                if sheets[left_id][case_id]["correctness"] is not None
                and sheets[right_id][case_id]["correctness"] is not None
            ]
            values = cohen_kappa(
                [sheets[left_id][case]["correctness"] for case in common],
                [sheets[right_id][case]["correctness"] for case in common],
            )
            if values is not None:
                agreement.append({"reviewers": [left_id, right_id], **values})
    return {
        "status": "PILOT" if reviewers else "NOT_EVALUATED",
        "reviewer_count": len(reviewers),
        "reviewers": reviewers,
        "overall_pooled_ratings": overall,
        "agreement": {
            "method": "unweighted Cohen's kappa on correctness_1_to_5, pairwise complete cases",
            "pairwise": agreement,
            "mean_pairwise_kappa": mean(row["cohen_kappa"] for row in agreement)
            if agreement
            else None,
        },
        "correctness_percent_definition": "normalized rating: mean correctness_1_to_5 / 5 * 100; this is not percent of correct cases or accuracy",
    }


def ingest(input_dir: Path) -> dict[str, Any]:
    paths = sorted(input_dir.glob("*.csv")) if input_dir.is_dir() else []
    sheets: dict[str, dict[str, dict[str, Any]]] = {}
    source_files = []
    for path in paths:
        reviewer_id, rows = validate_sheet(path)
        if reviewer_id in sheets:
            raise ValueError(f"duplicate reviewer_id across sheets: {reviewer_id}")
        sheets[reviewer_id] = rows
        source_files.append(path.name)
    result = summarize_sheets(sheets)
    result["source_files"] = source_files
    result["status_note"] = (
        "No reviewer sheets found; no scores were evaluated."
        if not sheets
        else "Pilot only; ratings are independent text-quality judgments, not exploit validation."
    )
    return result


def render_report(result: dict[str, Any]) -> str:
    if not result["reviewer_count"]:
        return "# Human evaluation status\n\n**NOT EVALUATED, N=0 reviewer.** No completed score sheets were found.\n"
    lines = [
        "# Human evaluation pilot results",
        "",
        f"Status: **{result['status']}**, N={result['reviewer_count']} reviewer(s).",
        "",
        "This is a project pilot and not the paper's Table 6 or consensus. No score proves that a generated flow works against a vulnerability.",
        "",
        f"Correctness percent is defined as {result['correctness_percent_definition']}.",
        "",
        "| Reviewer | Criterion | N scored | Cannot assess | Mean (1-5) | Normalized correctness rating (%) |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for reviewer_id, reviewer in result["reviewers"].items():
        for criterion, values in reviewer["criteria"].items():
            mean_score = "" if values["mean_1_to_5"] is None else f"{values['mean_1_to_5']:.3f}"
            pct = values.get("normalized_rating_percent")
            pct_text = "" if pct is None else f"{pct:.1f}"
            lines.append(
                f"| {reviewer_id} | {criterion} | {values['n_scored']} | {values['n_cannot_assess']} | {mean_score} | {pct_text} |"
            )
    for criterion, values in result["overall_pooled_ratings"].items():
        mean_score = "" if values["mean_1_to_5"] is None else f"{values['mean_1_to_5']:.3f}"
        pct = values.get("normalized_rating_percent")
        pct_text = "" if pct is None else f"{pct:.1f}"
        lines.append(
            f"| Pooled (not consensus) | {criterion} | {values['n_scored']} | {values['n_cannot_assess']} | {mean_score} | {pct_text} |"
        )
    lines.extend(["", "## Inter-rater agreement", "", result["agreement"]["method"], ""])
    if result["agreement"]["pairwise"]:
        lines.extend(
            [
                "| Reviewers | Common cases | Observed agreement | Cohen's kappa |",
                "|---|---:|---:|---:|",
            ]
        )
        for row in result["agreement"]["pairwise"]:
            lines.append(
                f"| {row['reviewers'][0]} / {row['reviewers'][1]} | {row['n_common_cases']} | {row['observed_agreement']:.3f} | {row['cohen_kappa']:.3f} |"
            )
    else:
        lines.append(
            "Not calculable with fewer than two reviewers with overlapping numeric correctness ratings."
        )
    lines.extend(["", f"Source sheets: {', '.join(result['source_files'])}.", ""])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input-dir", type=Path, default=Path("reports/human-evaluation/completed")
    )
    parser.add_argument("--out-json", type=Path, required=True)
    parser.add_argument("--out-report", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.out_json.exists() or args.out_report.exists():
        raise FileExistsError("refusing to overwrite human evaluation output")
    result = ingest(args.input_dir)
    for path in (args.out_json, args.out_report):
        path.parent.mkdir(parents=True, exist_ok=True)
    with args.out_json.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(result, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    with args.out_report.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(render_report(result))
    print(json.dumps({"status": result["status"], "reviewer_count": result["reviewer_count"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
