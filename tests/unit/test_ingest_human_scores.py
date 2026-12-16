"""Tests for the human score-sheet parser; fixtures are synthetic, never results."""

from __future__ import annotations

from pathlib import Path

from scripts.ingest_human_scores import ingest, validate_sheet

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = ROOT / "tests/fixtures/human_scores_synthetic"


def test_synthetic_fixture_sheets_validate_and_calculate_agreement() -> None:
    sheets = {}
    for path in sorted(FIXTURE_DIR.glob("*.csv")):
        reviewer_id, cases = validate_sheet(path)
        sheets[reviewer_id] = cases
    result = ingest(FIXTURE_DIR)
    assert result["status"] == "PILOT"
    assert result["reviewer_count"] == 2
    assert result["agreement"]["pairwise"][0]["n_common_cases"] == 20
    assert result["agreement"]["pairwise"][0]["cohen_kappa"] == 0.0
    assert result["overall_pooled_ratings"]["correctness"]["normalized_rating_percent"] == 70.0
    assert all("synthetic" in name.lower() for name in result["source_files"])


def test_no_completed_reviewer_sheets_means_not_evaluated(tmp_path) -> None:
    result = ingest(tmp_path)
    assert result["status"] == "NOT_EVALUATED"
    assert result["reviewer_count"] == 0
    assert result["reviewers"] == {}
