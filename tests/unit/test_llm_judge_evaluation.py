"""Tests use SYNTHETIC_TEST_FIXTURE data only; no pilot judgments or network calls."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from scripts.llm_judge import build_judge_inputs as builder
from scripts.llm_judge import run_judge
from scripts.llm_judge.validate_and_aggregate import (
    JudgmentValidationError,
    ordinal_krippendorff_alpha,
    quadratic_weighted_kappa,
    unique_case_ids,
    validate_judge_id,
    validate_judgment,
)

FIXTURE = (
    Path(__file__).parents[1]
    / "fixtures"
    / "llm_judge"
    / "judge_examples.SYNTHETIC_TEST_FIXTURE.json"
)


def _judgment(case_id: str = "P01") -> dict[str, object]:
    return {
        "case_id": case_id,
        "correctness": {
            "score": 3,
            "cannot_assess": False,
            "justification": "The phrase 'toy step' supports this score.",
        },
        "completeness": {
            "score": 3,
            "cannot_assess": False,
            "justification": "The phrase 'toy step' shows one phase.",
        },
        "clarity": {
            "score": 3,
            "cannot_assess": False,
            "justification": "The phrase 'toy step' is readable.",
        },
        "technical_consistency": {
            "score": 3,
            "cannot_assess": False,
            "justification": "The phrase 'toy step' has no stated conflict.",
        },
        "insufficient_information": False,
        "insufficient_information_justification": "",
        "technically_incorrect": False,
        "technically_incorrect_justification": "",
        "comment": "",
    }


def test_canonical_csv_verifies_line_ending_copy_but_detects_cell_and_header_changes(
    tmp_path: Path,
) -> None:
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    csv_text = fixture["canonical_csv"]
    source = tmp_path / "source.csv"
    source.write_bytes(b"\xef\xbb\xbf" + csv_text.replace("\n", "\r\n").encode())
    expected = builder.canonical_csv_sha256(source)

    lf_copy = tmp_path / "lf-copy.csv"
    lf_copy.write_bytes(csv_text.encode())
    assert builder.canonical_csv_sha256(lf_copy) == expected

    changed_cell = tmp_path / "changed-cell.csv"
    changed_cell.write_text("a,b\n1,changed\n", encoding="utf-8")
    assert builder.canonical_csv_sha256(changed_cell) != expected

    changed_header = tmp_path / "changed-header.csv"
    changed_header.write_text("a,other\n1,two\n", encoding="utf-8")
    assert builder.canonical_csv_sha256(changed_header) != expected


def test_schema_accepts_synthetic_judgment_and_rejects_bad_score_and_unknown_field() -> None:
    valid = _judgment()
    validate_judgment(valid, "P01")
    bad_score = json.loads(json.dumps(valid))
    bad_score["correctness"]["score"] = 6
    with pytest.raises(JudgmentValidationError):
        validate_judgment(bad_score, "P01")
    unknown = {**valid, "extra": "no"}
    with pytest.raises(JudgmentValidationError):
        validate_judgment(unknown, "P01")


def test_protocol_hash_mismatch_refuses_input_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    protocol_dir = tmp_path / "reports" / "llm-judge-evaluation"
    protocol_dir.mkdir(parents=True)
    (protocol_dir / "protocol.md").write_text("frozen synthetic protocol", encoding="utf-8")
    monkeypatch.setattr(builder, "EVAL_DIR", protocol_dir)
    monkeypatch.setattr(builder, "PROTOCOL_SHA256", "0" * 64)
    with pytest.raises(RuntimeError, match="hash differs"):
        builder.verify_frozen_protocol()


def test_output_under_human_evaluation_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(run_judge, "REPO_ROOT", tmp_path)
    target = tmp_path / "reports" / "human-evaluation" / "forbidden.json"
    with pytest.raises(ValueError, match="human-evaluation"):
        run_judge._ensure_safe_output(target)


def test_reviewer_style_judge_id_is_refused() -> None:
    with pytest.raises(JudgmentValidationError):
        validate_judge_id("reviewer_1")


def test_kappa_and_ordinal_alpha_match_hand_checked_toy() -> None:
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    rows = fixture["toy_ratings"]
    first, second = [row[0] for row in rows], [row[1] for row in rows]
    assert quadratic_weighted_kappa(first, second) == pytest.approx(0.0)
    assert ordinal_krippendorff_alpha([[row[0], row[1]] for row in rows]) == pytest.approx(0.0)


def test_duplicate_probe_labels_are_excluded_from_unique_case_summaries() -> None:
    case_order = ["P01", "DUP01", "P02", "DUP02"]
    assert unique_case_ids(case_order, {"DUP01": "P01", "DUP02": "P02"}) == ["P01", "P02"]


def test_manual_agent_preserves_raw_response_bytes_verbatim(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eval_dir = tmp_path / "reports" / "llm-judge-evaluation"
    prompt_dir = eval_dir / "inputs" / "pass-1"
    prompt_dir.mkdir(parents=True)
    (prompt_dir / "prompts.jsonl").write_text(
        json.dumps({"case_id": "P01", "prompt": "SYNTHETIC_TEST_FIXTURE prompt"}) + "\n",
        encoding="utf-8",
    )
    response_file = tmp_path / "synthetic-response.txt"
    response_bytes = json.dumps(_judgment(), indent=2).encode() + b"  \n"
    response_file.write_bytes(response_bytes)
    monkeypatch.setattr(run_judge, "EVAL_DIR", eval_dir)
    monkeypatch.setattr(run_judge, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(run_judge, "verify_frozen_protocol", lambda: "synthetic-hash")
    monkeypatch.setattr(run_judge, "verify_pass_input", lambda _pass_id: {})
    raw_path = run_judge.manual_agent("llm-judge-pass-1", "P01", response_file, 1)
    assert raw_path.read_bytes() == response_bytes
    assert (
        hashlib.sha256(raw_path.read_bytes()).hexdigest()
        == hashlib.sha256(response_bytes).hexdigest()
    )
