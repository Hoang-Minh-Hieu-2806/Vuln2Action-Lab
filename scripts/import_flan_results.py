"""Validate and score an externally generated FLAN-T5 fixed-test prediction file."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Iterable
from pathlib import Path
from statistics import mean
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT, ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from evaluation.generation.metrics import corpus_bleu, score_flow

EXPECTED_SPLIT_MANIFEST_SHA256 = "fa726c86192e178ad7507a39a95cae11e54b9eaf50adc854e57a5602e7d4e9db"
EXPECTED_ASSIGNMENTS_SHA256 = "ec317eb0dd7b4f6fed842d26b9566732df5fb796671eb4eac592187b8f97dc6b"
EXPECTED_SOURCE_DATASET_SHA256 = "c8f0ac889b97290e8bb53a914e85af444e18708a3de34645545b4b6b4b451bfb"
EXPECTED_CONFIG = {
    "baseline_model_name": "t5-base",
    "model_name": "google/flan-t5-base",
    "target_field": "target",
    "seed": 42,
    "max_input_length": 512,
    "max_target_length": 512,
    "per_device_batch_size": 8,
    "gradient_accumulation_steps": 4,
    "learning_rate": 5e-5,
    "num_train_epochs_schedule": 50,
    "executed_epochs": 5,
    "save_steps": 1000,
    "eval_steps": 100000,
    "logging_steps": 50,
    "save_total_limit": 1,
    "fp16": False,
    "gradient_checkpointing": True,
    "num_beams": 4,
    "eval_batch_size": 4,
    "distributed_processes": 2,
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_ids(ids: Iterable[str]) -> str:
    payload = json.dumps(sorted(ids), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as stream:
        return [json.loads(line) for line in stream if line.strip()]


def validate_rows(rows: list[dict[str, Any]], expected_ids: set[str]) -> None:
    ids = [str(row.get("cve_id", "")).strip() for row in rows]
    if any(not cve_id for cve_id in ids):
        raise ValueError("prediction contains a missing CVE id")
    if len(ids) != len(set(ids)):
        raise ValueError("prediction contains duplicate CVE ids")
    if set(ids) != expected_ids:
        missing = sorted(expected_ids - set(ids))[:5]
        extra = sorted(set(ids) - expected_ids)[:5]
        raise ValueError(
            f"prediction CVE ids do not match fixed test; missing={missing}, extra={extra}"
        )
    for index, row in enumerate(rows):
        if not isinstance(row.get("input"), str) or not isinstance(row.get("reference"), str):
            raise TypeError(f"prediction row {index} lacks input/reference text")
        if not isinstance(row.get("prediction"), str):
            raise TypeError(f"prediction row {index} lacks prediction text")


def validate_against_test_data(
    predictions: list[dict[str, Any]], test_rows: list[dict[str, Any]]
) -> None:
    by_id = {str(row["cve_id"]): row for row in test_rows}
    for row in predictions:
        expected = by_id[row["cve_id"]]
        if row["input"] != expected.get("input"):
            raise ValueError(f"input text mismatch for {row['cve_id']}")
        if row["reference"] != expected.get("target"):
            raise ValueError(f"reference text mismatch for {row['cve_id']}")


def summarize_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    if not rows:
        raise ValueError("cannot score an empty prediction file")
    scored = [score_flow(row["prediction"], row["reference"]) for row in rows]
    keys = sorted({key for item in scored for key in item})
    averages = {
        key: mean(values)
        for key in keys
        if (values := [float(item[key]) for item in scored if item[key] is not None])
    }
    return {
        "rows": len(rows),
        "sentence_bleu_mean": averages.get("bleu"),
        "corpus_bleu": corpus_bleu(
            [row["prediction"] for row in rows], [row["reference"] for row in rows]
        )["bleu"],
        "means_from_score_flow": averages,
        "unique_predictions": len({row["prediction"] for row in rows}),
        "unique_references": len({row["reference"] for row in rows}),
    }


def import_results(
    *,
    predictions_path: Path,
    evaluation_manifest_path: Path,
    training_manifest_path: Path,
    split_manifest_path: Path,
    assignments_path: Path,
    test_data_path: Path,
) -> dict[str, Any]:
    evaluation_manifest = json.loads(evaluation_manifest_path.read_text(encoding="utf-8"))
    training_manifest = json.loads(training_manifest_path.read_text(encoding="utf-8"))
    split_manifest = json.loads(split_manifest_path.read_text(encoding="utf-8"))
    if evaluation_manifest.get("status") != "COMPLETE":
        raise ValueError("evaluation manifest is not COMPLETE")
    if training_manifest.get("status") != "TRAIN_COMPLETE_AWAIT_EVAL":
        raise ValueError("training manifest status is not TRAIN_COMPLETE_AWAIT_EVAL")

    split_hash = sha256_file(split_manifest_path)
    if split_hash != EXPECTED_SPLIT_MANIFEST_SHA256:
        raise ValueError("T8 group split manifest hash differs from the pinned baseline")
    if training_manifest.get("source_manifest_sha256") != EXPECTED_SOURCE_DATASET_SHA256:
        raise ValueError("training run used a different T8 source dataset")
    if evaluation_manifest.get("split_manifest_sha256") != split_hash:
        raise ValueError("evaluation manifest references a different split manifest")
    assignment_hash = sha256_file(assignments_path)
    if assignment_hash != EXPECTED_ASSIGNMENTS_SHA256:
        raise ValueError("T8 group split assignments hash differs from the pinned baseline")
    if (
        training_manifest.get("assignments_sha256") != assignment_hash
        or evaluation_manifest.get("assignments_sha256") != assignment_hash
    ):
        raise ValueError("training/evaluation manifests reference different split assignments")
    train_manifest_hash = sha256_file(training_manifest_path)
    if evaluation_manifest.get("training_manifest_sha256") != train_manifest_hash:
        raise ValueError("evaluation output is not linked to the supplied training manifest")
    if evaluation_manifest.get("predictions_sha256") != sha256_file(predictions_path):
        raise ValueError("prediction file hash does not match evaluation manifest")

    expected_ids = set(split_manifest["splits"]["test"])
    if len(expected_ids) != 8_303:
        raise ValueError(
            f"pinned fixed test should contain 8,303 unique ids, got {len(expected_ids)}"
        )
    test_ids_hash = sha256_ids(expected_ids)
    if evaluation_manifest.get("test_cve_ids_sha256") != test_ids_hash:
        raise ValueError("evaluation manifest test ID hash differs from the frozen manifest")
    if training_manifest.get("test_cve_ids_sha256") != test_ids_hash:
        raise ValueError("training manifest test ID hash differs from the frozen manifest")
    if training_manifest.get("config") != EXPECTED_CONFIG:
        raise ValueError("training configuration differs from the locked T5-compatible protocol")
    test_data_hash = sha256_file(test_data_path)
    if test_data_hash != training_manifest["artifacts"]["dataset/flow_test.jsonl"]["sha256"]:
        raise ValueError("test data file hash differs from the training manifest")
    if evaluation_manifest.get("test_rows_sha256") != test_data_hash:
        raise ValueError("evaluation manifest references different test data")

    predictions = read_jsonl(predictions_path)
    test_rows = read_jsonl(test_data_path)
    validate_rows(predictions, expected_ids)
    test_ids = [str(row.get("cve_id", "")).strip() for row in test_rows]
    if len(test_ids) != len(set(test_ids)) or set(test_ids) != expected_ids:
        raise ValueError("test data CVE ids do not match the frozen test manifest")
    if any(
        not isinstance(row.get("input"), str) or not isinstance(row.get("target"), str)
        for row in test_rows
    ):
        raise ValueError("test data rows must contain input and target text")
    validate_against_test_data(predictions, test_rows)
    if evaluation_manifest.get("model_name") != "google/flan-t5-base":
        raise ValueError("candidate model name is not google/flan-t5-base")
    if evaluation_manifest.get("rows") != len(expected_ids):
        raise ValueError("evaluation manifest row count differs from the fixed test split")
    if evaluation_manifest.get("config") != training_manifest.get("config"):
        raise ValueError("training and evaluation configurations differ")
    if evaluation_manifest.get("repo_commit") != training_manifest.get("repo_commit"):
        raise ValueError("training and evaluation used different repository commits")

    metrics_code_hash = sha256_file(ROOT / "evaluation/generation/metrics.py")
    if evaluation_manifest.get("metrics_code_sha256") != metrics_code_hash:
        raise ValueError("metrics.py hash differs from the code used in the Kaggle run")
    return {
        "status": "IMPORTED_AND_VALIDATED",
        "model_name": evaluation_manifest["model_name"],
        "repo_commit": evaluation_manifest.get("repo_commit"),
        "config": evaluation_manifest["config"],
        "test_cve_ids_sha256": test_ids_hash,
        "split_manifest_sha256": split_hash,
        "assignments_sha256": assignment_hash,
        "predictions_sha256": sha256_file(predictions_path),
        "metrics_code_sha256": metrics_code_hash,
        "metrics": summarize_metrics(predictions),
        "interpretation": "Fixed-test evaluation; one candidate run. Not paper-comparable unless the baseline is rescored with the same metric implementation and protocol.",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--predictions", type=Path, required=True)
    parser.add_argument("--evaluation-manifest", type=Path, required=True)
    parser.add_argument("--training-manifest", type=Path, required=True)
    parser.add_argument(
        "--split-manifest",
        type=Path,
        default=ROOT / "data/external/t8_group_split/split_manifest.json",
    )
    parser.add_argument(
        "--assignments",
        type=Path,
        default=ROOT / "data/external/t8_group_split/split_assignments.jsonl",
    )
    parser.add_argument("--test-data", type=Path, required=True)
    parser.add_argument(
        "--out", type=Path, required=True, help="New output JSON path; must not exist"
    )
    parser.add_argument(
        "--report-out", type=Path, required=True, help="New Markdown report path; must not exist"
    )
    args = parser.parse_args(argv)
    if args.out.exists() or args.report_out.exists():
        raise FileExistsError("refusing to overwrite FLAN result output")
    result = import_results(
        predictions_path=args.predictions,
        evaluation_manifest_path=args.evaluation_manifest,
        training_manifest_path=args.training_manifest,
        split_manifest_path=args.split_manifest,
        assignments_path=args.assignments,
        test_data_path=args.test_data,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(result, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    metrics = result["metrics"]
    report = "\n".join(
        [
            "# Imported FLAN-T5-base fixed-test results",
            "",
            "Status: **IMPORTED_AND_VALIDATED**. This report is created only from an actual Kaggle output bundle.",
            "",
            f"- Model: `{result['model_name']}`",
            f"- Repository commit: `{result['repo_commit']}`",
            f"- Fixed test rows: {metrics['rows']}",
            f"- Test CVE ID SHA-256: `{result['test_cve_ids_sha256']}`",
            f"- Prediction SHA-256: `{result['predictions_sha256']}`",
            f"- Metrics code SHA-256: `{result['metrics_code_sha256']}`",
            "- Interpretation: NOT COMPARABLE to the paper; compare to T5 only after applying the same scorer and protocol to its saved predictions.",
            "",
            "## Metrics",
            "",
            "| Metric | Value |",
            "|---|---:|",
            f"| Sentence BLEU mean | {metrics['sentence_bleu_mean']:.6f} |",
            f"| Corpus BLEU | {metrics['corpus_bleu']:.6f} |",
            *[
                f"| {name} | {value:.6f} |"
                for name, value in sorted(metrics["means_from_score_flow"].items())
            ],
            "",
            f"Unique predictions / references: {metrics['unique_predictions']} / {metrics['unique_references']}.",
            "",
            "The score implementation is `evaluation/generation/metrics.py::score_flow` plus its `corpus_bleu` helper. No metric is claimed before this importer validates the downloaded rows and hashes.",
            "",
        ]
    )
    args.report_out.parent.mkdir(parents=True, exist_ok=True)
    with args.report_out.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(report)
    print(json.dumps({"status": result["status"], "metrics": result["metrics"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
