"""Grouped evaluation buckets rows by CVE characteristics without touching the data."""

import pytest

pytest.importorskip("sacrebleu")
pytest.importorskip("rouge_score")

from rouge_score import rouge_scorer
from sacrebleu import sentence_bleu

from scripts.grouped_generation_eval import (
    failure_modes,
    group_rows,
    phase_count,
    render_report,
    score_group,
)


def _row(cve_id: str, reference: str, prediction: str) -> dict:
    return {"cve_id": cve_id, "input": "desc", "reference": reference, "prediction": prediction}


def test_phase_count_and_failure_modes():
    assert phase_count("Explore: a Experiment: b Exploit: c") == 3
    assert "missing Exploit phase" in failure_modes("Explore: a Experiment: b")
    assert "empty prediction" in failure_modes("  ")
    assert "duplicated Explore" in failure_modes("Explore: a Explore: b")


def test_group_rows_uses_capec_and_step_metadata():
    rows = [
        _row("CVE-1", "Explore: a Experiment: b Exploit: c", "Explore: a"),
        _row("CVE-2", "Explore: d", "Explore: d Experiment: e Exploit: f"),
    ]
    flow = {
        "CVE-1": {"capec_id": "CAPEC-1", "capec_name": "One", "step_count": 4},
        "CVE-2": {"capec_id": "CAPEC-2", "capec_name": "Two", "step_count": 3},
    }
    groups = group_rows(rows, flow)
    assert set(groups["By CAPEC group"]) == {"CAPEC-1 One", "CAPEC-2 Two"}
    assert "4 step(s)" in groups["By reference step count"]
    assert "missing Exploit phase" in groups["By prediction failure mode"]
    assert sum(len(bucket) for bucket in groups["By reference length"].values()) == 2


def test_score_group_and_render_report():
    rows = [_row("CVE-1", "Explore: a Experiment: b Exploit: c", "Explore: a")]
    scorer = rouge_scorer.RougeScorer(["rougeL"])
    scored = score_group(rows, scorer, sentence_bleu)
    assert scored["n"] == 1 and 0 <= scored["rougeL"] <= 1 and 0 <= scored["weak_rate"] <= 1

    report = render_report(
        {"By reference length": {"short": rows}}, scorer, sentence_bleu, {"predictions": "p.jsonl"}
    )
    assert "# Grouped generation results" in report
    assert "| short | 1 |" in report
    assert "predictions" in report
