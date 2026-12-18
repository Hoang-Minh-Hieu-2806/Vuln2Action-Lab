import pytest

from vuln2action.pipeline.review import (
    export_feedback_records,
    list_review_events,
    record_feedback,
    record_mapping_review,
)

RUN_ID = "20261218T123456-0123456789ab"


def _run_dir(tmp_path):
    run_dir = tmp_path / RUN_ID
    run_dir.mkdir()
    return run_dir


def test_mapping_review_requires_existing_candidate_and_preserves_decision(tmp_path):
    run_dir = _run_dir(tmp_path)
    run = {"run_id": RUN_ID, "cve_id": "CVE-2021-41773"}
    mapping = {"direct_cve_mapping": {"matches": [{"edb_id": "EDB-123"}]}}

    event = record_mapping_review(
        run_dir,
        run,
        mapping,
        edb_id="edb-123",
        decision="accept",
        reviewer="reviewer-1",
        rationale="Reviewed source metadata; version applicability remains unverified.",
    )

    assert event["verification_status"] == "MANUALLY_REVIEWED"
    assert event["lab_verified"] is False
    assert len(event["mapping_snapshot_sha256"]) == 64
    assert list_review_events(run_dir, "mapping_reviews")[0]["edb_id"] == "EDB-123"
    with pytest.raises(ValueError, match="not a candidate"):
        record_mapping_review(
            run_dir,
            run,
            mapping,
            edb_id="EDB-999",
            decision="ACCEPT",
            reviewer="reviewer-1",
            rationale="No matching evidence.",
        )


def test_feedback_is_append_only_and_never_claims_training_export(tmp_path):
    run_dir = _run_dir(tmp_path)
    run = {
        "run_id": RUN_ID,
        "cve_id": "CVE-2021-41773",
        "workflow_source": "MODEL_GENERATED",
        "reproduction_verdict": "NOT_RUN",
        "lab_execution": "NOT_RUN",
    }
    first = record_feedback(
        run_dir,
        run,
        status="HUMAN_REVIEWED",
        reviewer="reviewer-1",
        rationale="Structure reviewed; correctness not assessed.",
    )
    second = record_feedback(
        run_dir,
        run,
        status="HUMAN_CORRECTED",
        reviewer="reviewer-2",
        rationale="Editorial annotation for a future dataset review.",
        corrected_workflow={"source": "HUMAN_AUTHORED", "steps": []},
    )

    records = export_feedback_records(tmp_path)
    assert len(records) == 2
    assert first["evidence_path"] != second["evidence_path"]
    assert all(item["training_export_status"] == "NOT_EXPORTED" for item in records)
    assert any(item["corrected_workflow_source"] == "HUMAN_AUTHORED" for item in records)
    assert all(item["reproduction_verdict"] == "NOT_RUN" for item in records)
    assert len(list_review_events(run_dir, "feedback")) == 2


def test_feedback_rejects_unlabeled_or_fabricated_lab_status(tmp_path):
    run_dir = _run_dir(tmp_path)
    run = {"run_id": RUN_ID, "cve_id": "CVE-2021-41773"}
    with pytest.raises(ValueError, match="status must be"):
        record_feedback(
            run_dir,
            run,
            status="LAB_VALIDATED",
            reviewer="reviewer-1",
            rationale="No lab run was performed.",
        )
    with pytest.raises(ValueError, match="requires a corrected workflow"):
        record_feedback(
            run_dir,
            run,
            status="HUMAN_CORRECTED",
            reviewer="reviewer-1",
            rationale="Correction.",
        )


def test_review_event_hash_mismatch_is_rejected(tmp_path):
    run_dir = _run_dir(tmp_path)
    event = record_feedback(
        run_dir,
        {"run_id": RUN_ID, "cve_id": "CVE-2021-41773"},
        status="REJECTED",
        reviewer="reviewer-1",
        rationale="Insufficient evidence.",
    )
    path = event["evidence_path"]
    with open(path, "a", encoding="utf-8") as handle:
        handle.write("tamper")
    with pytest.raises(ValueError, match="integrity mismatch"):
        list_review_events(run_dir, "feedback")
