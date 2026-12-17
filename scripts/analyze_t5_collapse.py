"""Audit local Stage 1 target and prediction diversity without changing inputs."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import re
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any


def read_jsonl(path: Path):
    with path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if line.strip():
                try:
                    yield json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"Invalid JSON in {path}:{line_number}") from exc


def normalise(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def entropy(counter: Counter[str]) -> float:
    total = sum(counter.values())
    if not total:
        return 0.0
    return -sum((count / total) * math.log2(count / total) for count in counter.values())


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def sha256_lf_normalized(path: Path) -> str:
    """Hash JSONL bytes after normalising Windows CRLF to LF for manifest checks."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for line in handle:
            digest.update(line.replace(b"\r\n", b"\n"))
    return digest.hexdigest()


def target_statistics(rows: list[dict[str, str]]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    targets = Counter(row["target"] for row in rows)
    normalized = Counter(normalise(row["target"]) for row in rows)
    normalized_original: dict[str, str] = {}
    by_capec: dict[str, Counter[str]] = defaultdict(Counter)
    target_capecs: dict[str, set[str]] = defaultdict(set)
    for row in rows:
        target = normalise(row["target"])
        normalized_original.setdefault(target, row["target"])
        by_capec[row["capec_id"]][target] += 1
        target_capecs[target].add(row["capec_id"])

    total = len(rows)
    most_common, top_count = normalized.most_common(1)[0] if normalized else ("", 0)
    per_capec_unique = [len(items) for items in by_capec.values()]
    singleton_types = sum(count == 1 for count in normalized.values())
    repeated_types = len(normalized) - singleton_types
    summary = {
        "total_samples": total,
        "empty_targets": sum(not row["target"].strip() for row in rows),
        "unique_targets_exact": len(targets),
        "unique_targets_normalized": len(normalized),
        "singleton_target_types": singleton_types,
        "repeated_target_types": repeated_types,
        "duplicate_rows_after_normalization": total - len(normalized),
        "duplicate_row_ratio": (total - len(normalized)) / total if total else 0.0,
        "most_frequent_target_count": top_count,
        "most_frequent_target_ratio": top_count / total if total else 0.0,
        "target_entropy_bits": entropy(normalized),
        "capec_label_count": len(by_capec),
        "average_unique_targets_per_capec": (
            sum(per_capec_unique) / len(per_capec_unique) if per_capec_unique else 0.0
        ),
        "capec_labels_with_single_target": sum(count == 1 for count in per_capec_unique),
        "targets_associated_with_multiple_capec_labels": sum(
            len(capecs) > 1 for capecs in target_capecs.values()
        ),
        "capec_labels_with_exactly_one_target": sum(len(items) == 1 for items in by_capec.values()),
        "top_target_preview": normalized_original.get(most_common, "")[:500],
    }
    top_rows = [
        {
            "rank": rank,
            "count": count,
            "ratio": count / total if total else 0.0,
            "capec_labels": len(target_capecs[target]),
            "target": normalized_original.get(target, "")[:1000],
        }
        for rank, (target, count) in enumerate(normalized.most_common(10), start=1)
    ]
    return summary, top_rows


def prediction_statistics(
    rows: list[dict[str, Any]],
    split_by_cve: dict[str, str] | None,
    capec_by_cve: dict[str, str] | None,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    predictions = [str(row.get("prediction") or "") for row in rows]
    references = [str(row.get("reference") or "") for row in rows]
    normalised_predictions = Counter(normalise(item) for item in predictions)
    normalised_references = {normalise(item) for item in references}
    token_re = re.compile(r"\w+", flags=re.UNICODE)
    phase_re = re.compile(r"\b(Explore|Experiment|Exploit)\s*:", re.IGNORECASE)
    repeated_trigram = 0
    repeated_trigram_instances = 0
    word_lengths = []
    phase_complete = 0
    invalid = 0
    for prediction in predictions:
        tokens = token_re.findall(prediction.casefold())
        word_lengths.append(len(tokens))
        trigrams = Counter(zip(tokens, tokens[1:], tokens[2:]))
        repeats = sum(count - 1 for count in trigrams.values() if count > 1)
        repeated_trigram_instances += repeats
        repeated_trigram += repeats > 0
        phases = set(phase_re.findall(prediction))
        folded_phases = {phase.casefold() for phase in phases}
        phase_complete += folded_phases == {"explore", "experiment", "exploit"}
        invalid += not bool(prediction.strip()) or not bool(phases)

    total = len(rows)
    top = normalised_predictions.most_common(10)
    ids = [str(row.get("cve_id") or "") for row in rows]
    split_counts: Counter[str] = Counter()
    if split_by_cve is not None:
        split_counts.update(split_by_cve.get(cve_id, "UNASSIGNED") for cve_id in ids)
    capec_rows: dict[str, list[str]] = defaultdict(list)
    if capec_by_cve is not None:
        for row, prediction in zip(rows, predictions, strict=True):
            capec_id = capec_by_cve.get(str(row.get("cve_id") or ""), "UNASSIGNED")
            capec_rows[capec_id].append(prediction)
    summary = {
        "rows": total,
        "unique_cve_ids": len(set(ids)),
        "unique_predictions_exact": len(set(predictions)),
        "unique_predictions_normalized": len(normalised_predictions),
        "unique_prediction_ratio": len(normalised_predictions) / total if total else 0.0,
        "duplicate_prediction_ratio": 1 - len(normalised_predictions) / total if total else 0.0,
        "top_prediction_count": top[0][1] if top else 0,
        "top_prediction_ratio": top[0][1] / total if total and top else 0.0,
        "empty_or_unstructured_outputs": invalid,
        "mean_prediction_words": sum(word_lengths) / total if total else 0.0,
        "outputs_with_repeated_trigram": repeated_trigram,
        "outputs_with_repeated_trigram_ratio": repeated_trigram / total if total else 0.0,
        "repeated_trigram_instances": repeated_trigram_instances,
        "all_three_phases_count": phase_complete,
        "all_three_phases_ratio": phase_complete / total if total else 0.0,
        "exact_prediction_reference_matches": sum(
            normalise(prediction) == normalise(reference)
            for prediction, reference in zip(predictions, references, strict=True)
        ),
        "unique_reference_targets": len(normalised_references),
        "prediction_to_reference_target_support_ratio": (
            len(normalised_predictions) / len(normalised_references)
            if normalised_references
            else 0.0
        ),
        "prediction_entropy_bits": entropy(normalised_predictions),
        "mean_repeated_trigram_instances_per_output": (
            repeated_trigram_instances / total if total else 0.0
        ),
        "split_membership_counts": dict(split_counts),
    }
    top_rows = [
        {
            "rank": rank,
            "count": count,
            "ratio": count / total if total else 0.0,
            "prediction": next(
                prediction for prediction in predictions if normalise(prediction) == target
            )[:1200],
        }
        for rank, (target, count) in enumerate(top, start=1)
    ]
    per_capec = [
        {
            "capec_id": capec_id,
            "rows": len(items),
            "unique_predictions": len({normalise(item) for item in items}),
            "top_prediction_ratio": max(Counter(normalise(item) for item in items).values())
            / len(items),
        }
        for capec_id, items in sorted(capec_rows.items())
    ]
    return summary, top_rows, per_capec


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dataset", type=Path, default=Path("data/external/t8_dataset/all_flows_slim.jsonl")
    )
    parser.add_argument(
        "--assignments",
        type=Path,
        default=Path("data/external/t8_group_split/split_assignments.jsonl"),
    )
    parser.add_argument(
        "--flow-train", type=Path, default=Path("data/external/t8_dataset/flow_train.jsonl")
    )
    parser.add_argument(
        "--flow-validation",
        type=Path,
        default=Path("data/external/t8_dataset/flow_validation.jsonl"),
    )
    parser.add_argument(
        "--t8-predictions",
        type=Path,
        default=Path(
            "data/external/t8_full_eval_output/t5_group_split_test_eval/predictions.jsonl"
        ),
    )
    parser.add_argument(
        "--stage2-predictions",
        type=Path,
        default=Path(
            "data/external/t5_stage2_full_eval_output/t5_stage2_test_eval/predictions.jsonl"
        ),
    )
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    if args.output_dir.exists():
        parser.error(f"output directory already exists; refusing to overwrite: {args.output_dir}")

    split_by_cve: dict[str, str] = {}
    assignments: dict[str, str] = {}
    for row in read_jsonl(args.assignments):
        cve_id = row["cve_id"]
        if cve_id in split_by_cve:
            raise ValueError(f"duplicate CVE in split assignments: {cve_id}")
        split_by_cve[cve_id] = row["split"]
        assignments[cve_id] = row["target"]

    split_rows: dict[str, list[dict[str, str]]] = defaultdict(list)
    input_by_cve: dict[str, str] = {}
    for source in (args.flow_train, args.flow_validation):
        for row in read_jsonl(source):
            if row["cve_id"] in input_by_cve:
                raise ValueError(f"duplicate CVE in source flow splits: {row['cve_id']}")
            input_by_cve[row["cve_id"]] = row["input"]
    capec_by_cve: dict[str, str] = {}
    assignment_target_mismatches = 0
    unmatched_cves = 0
    total_source_rows = 0
    for row in read_jsonl(args.dataset):
        total_source_rows += 1
        assigned = split_by_cve.get(row["cve_id"])
        if assigned is None:
            unmatched_cves += 1
            continue
        if normalise(row["target"]) != normalise(assignments[row["cve_id"]]):
            assignment_target_mismatches += 1
        row["input"] = input_by_cve.get(row["cve_id"], "")
        split_rows[assigned].append(row)
        capec_by_cve[row["cve_id"]] = row["capec_id"]

    report: dict[str, Any] = {
        "source_dataset": str(args.dataset),
        "source_dataset_bytes": args.dataset.stat().st_size,
        "source_dataset_sha256": sha256_file(args.dataset),
        "split_assignments": str(args.assignments),
        "split_assignments_sha256": sha256_file(args.assignments),
        "source_rows": total_source_rows,
        "assignment_rows": len(split_by_cve),
        "unmatched_source_cves": unmatched_cves,
        "assignment_target_mismatches": assignment_target_mismatches,
        "source_inputs_matched": sum(bool(input_by_cve.get(cve_id)) for cve_id in capec_by_cve),
        "source_inputs_sha256": {
            str(path): sha256_file(path) for path in (args.flow_train, args.flow_validation)
        },
        "splits": {},
    }
    target_top_rows: dict[str, list[dict[str, Any]]] = {}
    for split in ("train", "validation", "test"):
        summary, top_rows = target_statistics(split_rows[split])
        input_counts = Counter(normalise(row["input"]) for row in split_rows[split])
        input_targets: dict[str, set[str]] = defaultdict(set)
        input_capecs: dict[str, set[str]] = defaultdict(set)
        for row in split_rows[split]:
            normalised_input = normalise(row["input"])
            input_targets[normalised_input].add(normalise(row["target"]))
            input_capecs[normalised_input].add(row["capec_id"])
        summary.update(
            unique_inputs=len(input_counts),
            duplicate_input_rows=len(split_rows[split]) - len(input_counts),
            input_target_pairs_with_multiple_targets=sum(
                len(values) > 1 for values in input_targets.values()
            ),
            input_texts_with_multiple_capec_labels=sum(
                len(values) > 1 for values in input_capecs.values()
            ),
        )
        report["splits"][split] = summary
        target_top_rows[split] = top_rows

    output_summaries = {}
    prediction_top_rows = {}
    per_capec_prediction_rows = {}
    for name, path in (("t8_stage1", args.t8_predictions), ("t5_stage2", args.stage2_predictions)):
        rows = list(read_jsonl(path))
        split_map = split_by_cve if name == "t8_stage1" else None
        summary, top_rows, capec_rows = prediction_statistics(
            rows, split_map, capec_by_cve if name == "t8_stage1" else None
        )
        summary["source"] = str(path)
        summary["source_bytes"] = path.stat().st_size
        summary["source_sha256"] = sha256_file(path)
        summary["source_sha256_lf_normalized"] = sha256_lf_normalized(path)
        if name == "t8_stage1":
            test_ids = {cve_id for cve_id, split in split_by_cve.items() if split == "test"}
            prediction_ids = {row["cve_id"] for row in rows}
            summary["expected_test_cves"] = len(test_ids)
            summary["prediction_ids_exactly_test_set"] = prediction_ids == test_ids
            summary["unmatched_prediction_cves"] = len(prediction_ids - set(split_by_cve))
            summary["test_target_overlap_with_training"] = len(
                {normalise(row["target"]) for row in split_rows["test"]}
                & {normalise(row["target"]) for row in split_rows["train"]}
            )
            summary["unique_reference_target_support"] = report["splits"]["test"][
                "unique_targets_normalized"
            ]
            summary["prediction_unique_count_over_test_reference_support"] = (
                summary["unique_predictions_normalized"]
                / summary["unique_reference_target_support"]
            )
        output_summaries[name] = summary
        prediction_top_rows[name] = top_rows
        per_capec_prediction_rows[name] = capec_rows
    report["predictions"] = output_summaries

    args.output_dir.mkdir(parents=True)
    (args.output_dir / "diversity.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (args.output_dir / "target_top10.json").write_text(
        json.dumps(target_top_rows, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (args.output_dir / "prediction_top10.json").write_text(
        json.dumps(prediction_top_rows, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (args.output_dir / "prediction_capec_diversity.json").write_text(
        json.dumps(per_capec_prediction_rows, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    with (args.output_dir / "capec_target_diversity.csv").open(
        "w", encoding="utf-8", newline=""
    ) as handle:
        writer = csv.writer(handle)
        writer.writerow(["split", "capec_id", "rows", "unique_normalized_targets"])
        for split, rows in split_rows.items():
            counts: dict[str, set[str]] = defaultdict(set)
            row_counts: Counter[str] = Counter()
            for row in rows:
                counts[row["capec_id"]].add(normalise(row["target"]))
                row_counts[row["capec_id"]] += 1
            for capec_id in sorted(counts):
                writer.writerow([split, capec_id, row_counts[capec_id], len(counts[capec_id])])
    for name, rows in prediction_top_rows.items():
        with (args.output_dir / f"{name}_top10.csv").open(
            "w", encoding="utf-8", newline=""
        ) as handle:
            writer = csv.DictWriter(handle, fieldnames=rows[0].keys() if rows else ["rank"])
            writer.writeheader()
            writer.writerows(rows)
    print(json.dumps({"output_dir": str(args.output_dir), **report}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
