"""Smoke test for the offline Stage-2 predictions analyzer."""

from __future__ import annotations

import json
from pathlib import Path

from scripts import analyze_stage2_predictions


def test_analyze_stage2_predictions_reports_membership_and_baseline(tmp_path: Path):
    predictions = tmp_path / "predictions.jsonl"
    rows = [
        {
            "cve_id": "CVE-1",
            "input": "input one",
            "reference": "Explore: alpha beta Experiment: gamma Exploit: delta",
            "prediction": "Explore: alpha beta Experiment: gamma Exploit: delta",
        },
        {
            "cve_id": "CVE-2",
            "input": "input two",
            "reference": "Explore: alpha beta Experiment: gamma Exploit: delta",
            "prediction": "Explore: other Experiment: other Exploit: other",
        },
    ]
    predictions.write_text(
        "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
    )
    assignments = tmp_path / "assignments.jsonl"
    assignments.write_text(
        "".join(
            json.dumps({"cve_id": row["cve_id"], "split": "test"}) + "\n" for row in rows
        ),
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    assert analyze_stage2_predictions.main(
        [
            "--predictions",
            str(predictions),
            "--assignments",
            str(assignments),
            "--out",
            str(out),
        ]
    ) == 0
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["rows"] == 2
    assert report["membership"]["all_expected_split"] is True
    assert report["unique_predictions"] == 2
    assert report["unique_references"] == 1
    assert report["majority_reference_baseline"]["sentence_bleu"] > 0.0
    assert "Explore" in report["phase_metrics"]