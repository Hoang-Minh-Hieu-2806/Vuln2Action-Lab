"""Synthetic unit tests for the FLAN result importer; not model metrics."""

from __future__ import annotations

import pytest

from scripts.import_flan_results import (
    main,
    summarize_metrics,
    validate_against_test_data,
    validate_rows,
)


def test_synthetic_prediction_rows_validate_and_score() -> None:
    rows = [
        {
            "cve_id": "CVE-A",
            "input": "description A",
            "reference": "Explore: inspect. Experiment: test. Exploit: mitigate.",
            "prediction": "Explore: inspect. Experiment: test. Exploit: mitigate.",
        },
        {
            "cve_id": "CVE-B",
            "input": "description B",
            "reference": "Explore: review. Experiment: check. Exploit: patch.",
            "prediction": "Explore: review. Experiment: check. Exploit: patch.",
        },
    ]
    validate_rows(rows, {"CVE-A", "CVE-B"})
    metrics = summarize_metrics(rows)
    assert metrics["rows"] == 2
    assert metrics["unique_predictions"] == 2
    assert metrics["means_from_score_flow"]["output_validity"] == 1.0


def test_prediction_ids_must_match_without_duplicates() -> None:
    rows = [
        {"cve_id": "CVE-A", "input": "a", "reference": "r", "prediction": "p"},
        {"cve_id": "CVE-A", "input": "a", "reference": "r", "prediction": "p"},
    ]
    with pytest.raises(ValueError, match="duplicate"):
        validate_rows(rows, {"CVE-A", "CVE-B"})


def test_predictions_must_match_fixed_test_input_and_reference() -> None:
    predictions = [{"cve_id": "CVE-A", "input": "changed", "reference": "ref", "prediction": "out"}]
    test_rows = [{"cve_id": "CVE-A", "input": "original", "target": "ref"}]
    with pytest.raises(ValueError, match="input text mismatch"):
        validate_against_test_data(predictions, test_rows)


def test_existing_report_output_is_rejected_before_writing_json(tmp_path) -> None:
    output_json = tmp_path / "result.json"
    output_report = tmp_path / "result.md"
    output_report.write_text("user data", encoding="utf-8")
    with pytest.raises(FileExistsError, match="refusing to overwrite"):
        main(
            [
                "--predictions",
                str(tmp_path / "predictions.jsonl"),
                "--evaluation-manifest",
                str(tmp_path / "eval.json"),
                "--training-manifest",
                str(tmp_path / "train.json"),
                "--split-manifest",
                str(tmp_path / "split.json"),
                "--assignments",
                str(tmp_path / "assignments.jsonl"),
                "--test-data",
                str(tmp_path / "test.jsonl"),
                "--out",
                str(output_json),
                "--report-out",
                str(output_report),
            ]
        )
    assert not output_json.exists()
    assert output_report.read_text(encoding="utf-8") == "user data"
