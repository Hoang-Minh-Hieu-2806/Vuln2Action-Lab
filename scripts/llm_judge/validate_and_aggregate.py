"""Strictly validate frozen judgments and compute registered summaries."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import statistics
from collections import Counter, defaultdict
from collections.abc import Iterable
from typing import Any

from scripts.llm_judge.build_judge_inputs import (
    EVAL_DIR,
    PROTOCOL_COMMIT,
    PROTOCOL_SHA256,
    REPO_ROOT,
    verify_frozen_protocol,
    verify_pass_input,
)

DIMENSIONS = ("correctness", "completeness", "clarity", "technical_consistency")
TOP_KEYS = {
    "case_id",
    *DIMENSIONS,
    "insufficient_information",
    "insufficient_information_justification",
    "technically_incorrect",
    "technically_incorrect_justification",
    "comment",
}
PASS_IDS = tuple(f"llm-judge-pass-{number}" for number in (1, 2, 3))
EXPECTED_CASES = {f"P{number:02d}" for number in range(1, 21)}


class JudgmentValidationError(ValueError):
    """Raised for missing or malformed judge data; no score is repaired."""


def validate_judgment(item: Any, expected_case_id: str) -> None:
    if not isinstance(item, dict) or set(item) != TOP_KEYS:
        raise JudgmentValidationError("top-level fields do not exactly match schema")
    if item["case_id"] != expected_case_id:
        raise JudgmentValidationError("case_id does not match input")
    if str(item["case_id"]).lower().startswith(("reviewer", "expert")):
        raise JudgmentValidationError("forbidden judge-style case identifier")
    for dimension in DIMENSIONS:
        value = item[dimension]
        if not isinstance(value, dict) or set(value) != {"score", "cannot_assess", "justification"}:
            raise JudgmentValidationError(f"{dimension} does not match schema")
        cannot_assess = value["cannot_assess"]
        if not isinstance(cannot_assess, bool):
            raise JudgmentValidationError(f"{dimension}.cannot_assess must be boolean")
        score = value["score"]
        if cannot_assess:
            if score is not None:
                raise JudgmentValidationError(f"{dimension}: cannot_assess requires null score")
        elif type(score) is not int or not 1 <= score <= 5:
            raise JudgmentValidationError(f"{dimension}.score must be integer 1-5")
        if not isinstance(value["justification"], str) or not value["justification"].strip():
            raise JudgmentValidationError(f"{dimension}.justification is required")
    for flag in ("insufficient_information", "technically_incorrect"):
        if not isinstance(item[flag], bool):
            raise JudgmentValidationError(f"{flag} must be boolean")
        explanation = item[f"{flag}_justification"]
        if not isinstance(explanation, str):
            raise JudgmentValidationError(f"{flag} justification must be text")
        if item[flag] and not explanation.strip():
            raise JudgmentValidationError(f"{flag} requires an explanation")
        if not item[flag] and explanation:
            raise JudgmentValidationError(f"{flag} explanation must be empty when false")
    if not isinstance(item["comment"], str):
        raise JudgmentValidationError("comment must be text")


def validate_judge_id(judge_id: str) -> None:
    if judge_id not in PASS_IDS:
        raise JudgmentValidationError("judge id must be llm-judge-pass-1..3")


def unique_case_ids(case_order: list[str], duplicate_map: dict[str, str]) -> list[str]:
    return [case_id for case_id in case_order if case_id not in duplicate_map]


def quadratic_weighted_kappa(
    left: list[int], right: list[int], categories: int = 5
) -> float | None:
    pairs = [(a, b) for a, b in zip(left, right, strict=True) if a is not None and b is not None]
    if not pairs:
        return None
    n = len(pairs)
    observed = Counter(pairs)
    row = Counter(a for a, _ in pairs)
    col = Counter(b for _, b in pairs)
    observed_disagreement = (
        sum(count * ((a - b) / (categories - 1)) ** 2 for (a, b), count in observed.items()) / n
    )
    expected_disagreement = sum(
        row[a] * col[b] / n**2 * ((a - b) / (categories - 1)) ** 2
        for a in range(1, categories + 1)
        for b in range(1, categories + 1)
    )
    return None if expected_disagreement == 0 else 1 - observed_disagreement / expected_disagreement


def ordinal_krippendorff_alpha(units: list[list[int | None]], categories: int = 5) -> float | None:
    usable = [[int(value) for value in unit if value is not None] for unit in units]
    usable = [unit for unit in usable if len(unit) >= 2]
    all_values = [value for unit in usable for value in unit]
    if not all_values:
        return None
    counts = Counter(all_values)
    total = len(all_values)
    distances = [[0.0] * (categories + 1) for _ in range(categories + 1)]
    for left in range(1, categories + 1):
        for right in range(1, categories + 1):
            low, high = sorted((left, right))
            if low == high:
                continue
            interior = sum(counts[c] for c in range(low, high + 1))
            distances[left][right] = (interior - (counts[low] + counts[high]) / 2) ** 2
    coincidence = [[0.0] * (categories + 1) for _ in range(categories + 1)]
    for unit in usable:
        weight = 1 / (len(unit) - 1)
        for left_index, left in enumerate(unit):
            for right_index, right in enumerate(unit):
                if left_index == right_index:
                    continue
                coincidence[left][right] += weight
    expected = [
        [
            counts[left] * (counts[right] - (1 if left == right else 0)) / (total - 1)
            for right in range(categories + 1)
        ]
        for left in range(categories + 1)
    ]
    observed_mass = sum(sum(row) for row in coincidence)
    expected_mass = sum(sum(row) for row in expected)
    observed_disagreement = (
        sum(
            coincidence[a][b] * distances[a][b]
            for a in range(1, categories + 1)
            for b in range(1, categories + 1)
        )
        / observed_mass
    )
    expected_disagreement = (
        sum(
            expected[a][b] * distances[a][b]
            for a in range(1, categories + 1)
            for b in range(1, categories + 1)
        )
        / expected_mass
    )
    return None if expected_disagreement == 0 else 1 - observed_disagreement / expected_disagreement


def _mean(values: Iterable[float]) -> float | None:
    data = list(values)
    return statistics.mean(data) if data else None


def _rank(values: list[float]) -> list[float]:
    order = sorted(range(len(values)), key=values.__getitem__)
    ranks = [0.0] * len(values)
    index = 0
    while index < len(order):
        end = index + 1
        while end < len(order) and values[order[end]] == values[order[index]]:
            end += 1
        rank = (index + 1 + end) / 2
        for slot in range(index, end):
            ranks[order[slot]] = rank
        index = end
    return ranks


def spearman(left: list[float], right: list[float]) -> float | None:
    if len(left) != len(right) or len(left) < 2:
        return None
    x, y = _rank(left), _rank(right)
    mean_x, mean_y = statistics.mean(x), statistics.mean(y)
    numerator = sum((a - mean_x) * (b - mean_y) for a, b in zip(x, y, strict=True))
    denominator = math.sqrt(sum((a - mean_x) ** 2 for a in x) * sum((b - mean_y) ** 2 for b in y))
    return None if denominator == 0 else numerator / denominator


def _load_pass(pass_id: str) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    validate_judge_id(pass_id)
    pass_key = pass_id.removeprefix("llm-judge-")
    input_manifest = verify_pass_input(pass_id)
    input_manifest_path = EVAL_DIR / "inputs" / pass_key / "manifest.json"
    saved_manifest = json.loads(input_manifest_path.read_text(encoding="utf-8"))
    if saved_manifest != input_manifest:
        raise JudgmentValidationError(f"{pass_id}: input manifest changed")
    expected_ids = input_manifest["case_order"]
    if len(expected_ids) != 23 or len(set(expected_ids)) != 23:
        raise JudgmentValidationError(f"{pass_id}: input manifest must list 23 unique labels")
    raw_dir = EVAL_DIR / "judgments" / pass_id / "raw"
    judgments: dict[str, dict[str, Any]] = {}
    failures: list[str] = []
    for case_id in expected_ids:
        attempts = [raw_dir / f"{case_id}.attempt-{attempt}.txt" for attempt in (1, 2)]
        existing = [path for path in attempts if path.is_file()]
        if not existing:
            failures.append(f"{case_id}: missing judgment")
            continue
        if attempts[1].is_file():
            if not attempts[0].is_file():
                failures.append(f"{case_id}: retry exists without original raw response")
                continue
            try:
                json.loads(attempts[0].read_text(encoding="utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass
            else:
                failures.append(f"{case_id}: retry was used although original JSON was well formed")
                continue
        parsed = None
        for path in existing:
            attempt_number = 1 if path == attempts[0] else 2
            metadata_path = (
                EVAL_DIR
                / "judgments"
                / pass_id
                / "metadata"
                / f"{case_id}.attempt-{attempt_number}.json"
            )
            if not metadata_path.is_file():
                failures.append(f"{case_id}: missing request metadata for attempt {attempt_number}")
                continue
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            if (
                metadata.get("pass_id") != pass_id
                or metadata.get("case_id") != case_id
                or metadata.get("protocol_commit") != PROTOCOL_COMMIT
                or metadata.get("protocol_sha256") != PROTOCOL_SHA256
                or metadata.get("raw_sha256") != hashlib.sha256(path.read_bytes()).hexdigest()
            ):
                failures.append(f"{case_id}: request metadata or raw hash mismatch")
                continue
            try:
                parsed = json.loads(path.read_text(encoding="utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                if path == attempts[-1]:
                    failures.append(f"{case_id}: malformed JSON after retry ({error})")
                continue
            break
        if parsed is None:
            failures.append(f"{case_id}: malformed JSON without a successful retry")
            continue
        try:
            validate_judgment(parsed, case_id)
        except JudgmentValidationError as error:
            failures.append(f"{case_id}: {error}")
            continue
        judgments[case_id] = parsed
    if failures:
        raise JudgmentValidationError(f"{pass_id} validation failed:\n" + "\n".join(failures))
    return judgments, input_manifest["duplicate_probe_map"]


def aggregate() -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any]]:
    verify_frozen_protocol()
    passes: dict[str, dict[str, dict[str, Any]]] = {}
    duplicate_maps: dict[str, dict[str, str]] = {}
    for pass_id in PASS_IDS:
        passes[pass_id], duplicate_maps[pass_id] = _load_pass(pass_id)
    base_case_ids = unique_case_ids(
        json.loads((EVAL_DIR / "inputs" / "pass-1" / "manifest.json").read_text(encoding="utf-8"))[
            "case_order"
        ],
        duplicate_maps[PASS_IDS[0]],
    )
    if set(base_case_ids) != EXPECTED_CASES:
        raise JudgmentValidationError(
            "Duplicate exclusion did not leave exactly the 20 expected cases"
        )
    base_case_ids.sort()
    if any(
        set(passes[pass_id]) != EXPECTED_CASES | set(duplicate_maps[pass_id])
        for pass_id in PASS_IDS
    ):
        raise JudgmentValidationError(
            "A pass does not contain exactly 20 cases and its 3 duplicate probes"
        )
    scores: list[dict[str, Any]] = []
    dimension_summary: dict[str, Any] = {}
    consistency: dict[str, Any] = {
        "weighted_cohen_kappa_quadratic": {},
        "krippendorff_alpha_ordinal": {},
        "duplicate_probes": {},
    }
    for dimension in DIMENSIONS:
        all_values: list[int] = []
        pass_values: dict[str, list[int | None]] = {}
        cannot_assess: dict[str, int] = {}
        for pass_id in PASS_IDS:
            values: list[int | None] = []
            for case_id in base_case_ids:
                result = passes[pass_id][case_id][dimension]
                values.append(result["score"])
                if result["score"] is not None:
                    all_values.append(result["score"])
            pass_values[pass_id] = values
            cannot_assess[pass_id] = sum(value is None for value in values)
        dimension_summary[dimension] = {
            "overall": {
                "mean": _mean(all_values),
                "median": statistics.median(all_values) if all_values else None,
                "sample_sd": statistics.stdev(all_values) if len(all_values) > 1 else None,
                "min": min(all_values) if all_values else None,
                "max": max(all_values) if all_values else None,
                "n_ratings": len(all_values),
                "distribution": dict(sorted(Counter(all_values).items())),
            },
            "by_pass": {},
            "cannot_assess_by_pass": cannot_assess,
        }
        for pass_id, values in pass_values.items():
            valid = [value for value in values if value is not None]
            dimension_summary[dimension]["by_pass"][pass_id] = {
                "mean": _mean(valid),
                "median": statistics.median(valid) if valid else None,
                "sample_sd": statistics.stdev(valid) if len(valid) > 1 else None,
                "min": min(valid) if valid else None,
                "max": max(valid) if valid else None,
                "n_ratings": len(valid),
            }
        consistency["weighted_cohen_kappa_quadratic"][dimension] = {}
        for index, left_pass in enumerate(PASS_IDS):
            for right_pass in PASS_IDS[index + 1 :]:
                left, right = pass_values[left_pass], pass_values[right_pass]
                valid_pairs = [
                    (a, b)
                    for a, b in zip(left, right, strict=True)
                    if a is not None and b is not None
                ]
                consistency["weighted_cohen_kappa_quadratic"][dimension][
                    f"{left_pass}__{right_pass}"
                ] = {
                    "kappa": quadratic_weighted_kappa(left, right),
                    "n_paired_scores": len(valid_pairs),
                    "excluded_cannot_assess_pairs": 20 - len(valid_pairs),
                }
        units = [[pass_values[pass_id][index] for pass_id in PASS_IDS] for index in range(20)]
        consistency["krippendorff_alpha_ordinal"][dimension] = {
            "alpha": ordinal_krippendorff_alpha(units),
            "n_cases_with_at_least_two_scores": sum(
                sum(value is not None for value in unit) >= 2 for unit in units
            ),
            "formula": "1 - Do/De; ordinal delta(c,k)=(sum pooled frequencies c..k - (n_c+n_k)/2)^2",
            "implementation": "local implementation, Python standard library; protocol v1.0",
        }
        deltas = []
        for pass_id in PASS_IDS:
            for duplicate_id, original_id in duplicate_maps[pass_id].items():
                original = passes[pass_id][original_id][dimension]["score"]
                duplicate = passes[pass_id][duplicate_id][dimension]["score"]
                deltas.append(
                    {
                        "pass_id": pass_id,
                        "duplicate_id": duplicate_id,
                        "original_case_id": original_id,
                        "absolute_score_difference": abs(original - duplicate)
                        if original is not None and duplicate is not None
                        else None,
                        "cannot_assess_mismatch": (original is None) != (duplicate is None),
                    }
                )
        numeric_deltas = [
            entry["absolute_score_difference"]
            for entry in deltas
            if entry["absolute_score_difference"] is not None
        ]
        consistency["duplicate_probes"][dimension] = {
            "differences": deltas,
            "mean_absolute_score_difference": _mean(numeric_deltas),
            "cannot_assess_mismatches": sum(entry["cannot_assess_mismatch"] for entry in deltas),
        }
        for case_index, case_id in enumerate(base_case_ids):
            mean_case_score = _mean(
                passes[pass_id][case_id][dimension]["score"]
                for pass_id in PASS_IDS
                if passes[pass_id][case_id][dimension]["score"] is not None
            )
            scores.append(
                {"case_id": case_id, "dimension": dimension, "mean_across_passes": mean_case_score}
            )

    flags = {}
    for flag in ("insufficient_information", "technically_incorrect"):
        flags[flag] = {
            "by_pass": {
                pass_id: sum(passes[pass_id][case_id][flag] for case_id in EXPECTED_CASES)
                for pass_id in PASS_IDS
            },
            "overall_count": sum(
                passes[pass_id][case_id][flag] for pass_id in PASS_IDS for case_id in EXPECTED_CASES
            ),
            "total_opportunities": 60,
        }
    # Workflow lengths and CAPEC labels come from the frozen reviewer-visible inputs.
    rows_by_pass: dict[str, dict[str, dict[str, str]]] = {}
    for pass_id in PASS_IDS:
        rows_by_pass[pass_id] = {}
        for line in (
            (EVAL_DIR / "inputs" / pass_id.removeprefix("llm-judge-") / "prompts.jsonl")
            .read_text(encoding="utf-8")
            .splitlines()
        ):
            item = json.loads(line)
            if item["case_id"] in EXPECTED_CASES:
                prompt = item["prompt"]
                marker = "CASE INPUT (only the eight reviewer-visible fields):\n"
                case_data = json.loads(prompt.split(marker, 1)[1])
                rows_by_pass[pass_id][item["case_id"]] = case_data
        if len(rows_by_pass[pass_id]) != 20:
            raise JudgmentValidationError(
                "Visible input data did not contain exactly 20 unique cases"
            )
    first_pass_rows = rows_by_pass[PASS_IDS[0]]
    capec_scores: dict[str, Any] = {}
    correlations: dict[str, Any] = {}
    length_words = {
        case_id: len(case["generated_flow"].split()) for case_id, case in first_pass_rows.items()
    }
    for dimension in DIMENSIONS:
        case_means: dict[str, float] = {}
        for case_id in EXPECTED_CASES:
            value = _mean(
                passes[pass_id][case_id][dimension]["score"]
                for pass_id in PASS_IDS
                if passes[pass_id][case_id][dimension]["score"] is not None
            )
            if value is not None:
                case_means[case_id] = value
        common = sorted(case_means)
        correlations[dimension] = {
            "spearman_rho": spearman(
                [case_means[case] for case in common], [length_words[case] for case in common]
            ),
            "n_cases": len(common),
            "workflow_length_measure": "whitespace-separated word count",
        }
        groups: dict[str, list[float]] = defaultdict(list)
        for case_id, value in case_means.items():
            groups[first_pass_rows[case_id]["capec_id"]].append(value)
        capec_scores[dimension] = {
            capec: {"mean_score": _mean(values), "n_cases": len(values)}
            for capec, values in sorted(groups.items())
        }
    disagreements = {}
    for dimension in DIMENSIONS:
        cases = []
        for case_id in sorted(EXPECTED_CASES):
            values = [passes[pass_id][case_id][dimension]["score"] for pass_id in PASS_IDS]
            numeric = [value for value in values if value is not None]
            if len(numeric) > 1 and max(numeric) - min(numeric) >= 2:
                cases.append(
                    {"case_id": case_id, "scores_by_pass": dict(zip(PASS_IDS, values, strict=True))}
                )
        disagreements[dimension] = {"count": len(cases), "cases": cases}
    summary = {
        "evaluation_label": "supplementary automated LLM-judge; not human evaluation",
        "human_reviewers": 0,
        "unique_case_count": 20,
        "passes": list(PASS_IDS),
        "dimensions": dimension_summary,
        "flags": flags,
        "score_by_capec": capec_scores,
        "spearman_score_vs_workflow_length": correlations,
        "cases_with_pass_disagreement_at_least_2": disagreements,
        "statistics_library": "Python standard library; custom weighted kappa/ordinal alpha/Spearman implementation",
    }
    scores = []
    for pass_id in PASS_IDS:
        for case_id in sorted(EXPECTED_CASES):
            for dimension in DIMENSIONS:
                rating = passes[pass_id][case_id][dimension]
                scores.append(
                    {
                        "pass_id": pass_id,
                        "case_id": case_id,
                        "dimension": dimension,
                        "score": rating["score"],
                        "cannot_assess": rating["cannot_assess"],
                        "justification": rating["justification"],
                    }
                )
    return scores, summary, consistency


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    scores, summary, consistency = aggregate()
    out_dir = EVAL_DIR / "analysis"
    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / "scores.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=(
                "pass_id",
                "case_id",
                "dimension",
                "score",
                "cannot_assess",
                "justification",
            ),
        )
        writer.writeheader()
        writer.writerows(scores)
    (out_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (out_dir / "consistency.json").write_text(
        json.dumps(consistency, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"Validated {len(scores)} unique-case ratings; outputs: {out_dir.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
