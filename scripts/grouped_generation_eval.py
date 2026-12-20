"""Grouped BLEU/ROUGE analysis of T5 fixed-test predictions.

Links aggregate generation quality back to CVE characteristics so a report can
say which groups the system handles well and which fail, instead of one number.

Usage (from the repository root):
    python scripts/grouped_generation_eval.py \
        --predictions data/external/t5_stage1_resume6_eval_output/predictions.jsonl \
        --flow C:/.../seed45/flow_test.jsonl \
        --out reports/e2e_completion/grouped_generation_results.md

`--flow` is optional; without it the CAPEC and step-count groups are omitted.
This only reads local artifacts and writes the markdown report.
"""

from __future__ import annotations

import argparse
import json
import statistics
from pathlib import Path
from typing import Any

PHASES = ("Explore", "Experiment", "Exploit")
WEAK_ROUGE_L = 0.2


def load_predictions(path: Path) -> list[dict[str, Any]]:
    rows = [json.loads(line) for line in path.open(encoding="utf-8") if line.strip()]
    for row in rows:
        if not {"cve_id", "input", "reference", "prediction"} <= set(row):
            raise ValueError(f"prediction row {row.get('cve_id')!r} is missing required fields")
    return rows


def load_flow_metadata(path: Path) -> dict[str, dict[str, Any]]:
    meta = {}
    for line in path.open(encoding="utf-8"):
        if line.strip():
            row = json.loads(line)
            meta[row["cve_id"]] = row
    return meta


def phase_count(text: str) -> int:
    return sum(phase in text for phase in PHASES)


def failure_modes(text: str) -> set[str]:
    modes = set()
    if not text.strip():
        modes.add("empty prediction")
    if "Exploit" not in text:
        modes.add("missing Exploit phase")
    if phase_count(text) == 3:
        modes.add("all 3 phases present")
    for phase in PHASES:
        if text.count(phase) > 1:
            modes.add(f"duplicated {phase}")
    return modes


def length_band(length: int, q1: int, q3: int) -> str:
    if length < q1:
        return "short reference (< Q1)"
    if length <= q3:
        return "medium reference (Q1-Q3)"
    return "long reference (> Q3)"


def group_rows(
    rows: list[dict[str, Any]], flow: dict[str, dict[str, Any]] | None = None
) -> dict[str, dict[str, list[dict[str, Any]]]]:
    """Bucket rows by CVE characteristics; every row appears in each grouping."""
    lengths = sorted(len(row["reference"]) for row in rows)
    q1, q3 = lengths[len(lengths) // 4], lengths[3 * len(lengths) // 4]
    groups: dict[str, dict[str, list[dict[str, Any]]]] = {
        "By reference length": {},
        "By prediction failure mode": {},
    }
    if flow is not None:
        groups["By CAPEC group"] = {}
        groups["By reference step count"] = {}
    for row in rows:
        groups["By reference length"].setdefault(
            length_band(len(row["reference"]), q1, q3), []
        ).append(row)
        for mode in failure_modes(row["prediction"]):
            groups["By prediction failure mode"].setdefault(mode, []).append(row)
        if flow is not None:
            meta = flow.get(row["cve_id"], {})
            capec = f"{meta.get('capec_id', 'unknown')} {meta.get('capec_name', '')}".strip()
            groups["By CAPEC group"].setdefault(capec, []).append(row)
            steps = meta.get("step_count")
            groups["By reference step count"].setdefault(
                f"{steps} step(s)" if steps is not None else "unknown", []
            ).append(row)
    return groups


def score_group(rows: list[dict[str, Any]], scorer: Any, bleu: Any) -> dict[str, float]:
    bleus = [bleu(row["prediction"], [row["reference"]]).score / 100 for row in rows]
    rouges = [scorer.score(row["reference"], row["prediction"])["rougeL"].fmeasure for row in rows]
    return {
        "n": len(rows),
        "bleu": statistics.mean(bleus),
        "rougeL": statistics.mean(rouges),
        "weak_rate": sum(value < WEAK_ROUGE_L for value in rouges) / len(rows),
    }


def render_report(
    groups: dict[str, dict[str, list[dict[str, Any]]]],
    scorer: Any,
    bleu: Any,
    sources: dict[str, str],
) -> str:
    lines = [
        "# Grouped generation results (Stage 1 fixed test)",
        "",
        "## Sources",
        "",
        *[f"- {name}: `{value}`" for name, value in sources.items()],
        "",
        (
            "Metrics are per-row sentence BLEU and ROUGE-L F1 averaged inside each group; "
            f"`weak` is the share of rows with ROUGE-L < {WEAK_ROUGE_L}."
        ),
        "",
    ]
    for title, buckets in groups.items():
        lines += [
            f"## {title}",
            "",
            "| Group | n | BLEU | ROUGE-L | Weak |",
            "|---|---:|---:|---:|---:|",
        ]
        scored = {name: score_group(bucket, scorer, bleu) for name, bucket in buckets.items()}
        for name, value in sorted(scored.items(), key=lambda item: -item[1]["rougeL"]):
            lines.append(
                f"| {name} | {value['n']} | {value['bleu']:.4f} | {value['rougeL']:.4f} | "
                f"{value['weak_rate']:.0%} |"
            )
        lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--predictions", required=True, type=Path)
    parser.add_argument(
        "--flow", default=None, type=Path, help="flow_test.jsonl with CAPEC metadata"
    )
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)

    from rouge_score import rouge_scorer
    from sacrebleu import sentence_bleu

    rows = load_predictions(args.predictions)
    flow = load_flow_metadata(args.flow) if args.flow else None
    groups = group_rows(rows, flow)
    sources = {"predictions": str(args.predictions)}
    if args.flow:
        sources["flow metadata"] = str(args.flow)
    report = render_report(groups, rouge_scorer.RougeScorer(["rougeL"]), sentence_bleu, sources)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(report + "\n", encoding="utf-8")
    print(report)
    print(f"written: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
