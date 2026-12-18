import json

import pytest

from vuln2action.domain import Workflow, WorkflowStep
from vuln2action.pipeline.action_review import ReviewStore
from vuln2action.reproduction.action_adapter import ActionRequest, canonical_hash


def setup(tmp_path):
    run = tmp_path / "20261218T123456-0123456789ab"
    run.mkdir()
    workflow = Workflow(
        cve_id="CVE-2021-41773",
        provider="t5",
        lab_id="cve-2021-41773-apache",
        raw_generation="all phases",
        generation_metadata={"workflow_source": "MODEL_GENERATED"},
        steps=[
            WorkflowStep(id=p.lower(), action=p + " step", detail="inspect " + p)
            for p in ["Explore", "Experiment", "Exploit"]
        ],
    )
    request = ActionRequest(
        run_id=run.name,
        workflow_sha256=canonical_hash(workflow.model_dump(mode="json")),
        step_id="explore",
        action_id="CHECK_TARGET_HEALTH",
        parameters={"target": "vulnerable"},
    )
    return run, workflow, request


def test_restart_persistence_and_superseding_rejection(tmp_path):
    run, workflow, request = setup(tmp_path)
    store = ReviewStore(run)
    first = store.create(workflow, request)
    pid = first["proposal_id"]
    assert ReviewStore(run).validate(pid, request)["status"] == "REVIEW_PENDING"
    approved = store.decide(
        pid,
        reviewer="local-owner",
        decision="APPROVED",
        reason="reviewed",
        expected_event_hash=first["integrity_sha256"],
    )
    assert ReviewStore(run).validate(pid, request)["status"] == "APPROVED"
    with pytest.raises(ValueError, match="duplicate"):
        store.decide(
            pid,
            reviewer="local-owner",
            decision="APPROVED",
            reason="retry",
            expected_event_hash=first["integrity_sha256"],
        )
    store.decide(
        pid,
        reviewer="local-owner",
        decision="REJECTED",
        reason="new evidence",
        expected_event_hash=approved["integrity_sha256"],
    )
    assert store.validate(pid, request) == {
        "status": "REVIEW_REJECTED",
        "execution_status": "EXECUTION_NOT_IMPLEMENTED",
    }
    assert len(store.history(pid)) == 3


@pytest.mark.parametrize(
    "field,value,reason",
    [
        ("workflow_sha256", "a" * 64, "WORKFLOW_HASH_MISMATCH"),
        ("step_id", "experiment", "REQUEST_HASH_MISMATCH"),
        ("registry_version", "future", "REGISTRY_VERSION_MISMATCH"),
    ],
)
def test_stale_request(tmp_path, field, value, reason):
    run, workflow, request = setup(tmp_path)
    store = ReviewStore(run)
    event = store.create(workflow, request)
    assert (
        store.validate(event["proposal_id"], request.model_copy(update={field: value}))["status"]
        == reason
    )


def test_tamper_invalid_reviewer_and_lock(tmp_path):
    run, workflow, request = setup(tmp_path)
    store = ReviewStore(run)
    event = store.create(workflow, request)
    pid = event["proposal_id"]
    with pytest.raises(ValueError):
        store.decide(
            pid,
            reviewer="attacker",
            decision="APPROVED",
            reason="bad",
            expected_event_hash=event["integrity_sha256"],
        )
    directory = store.root / pid
    (directory / ".writing").mkdir()
    with pytest.raises(FileExistsError):
        store.decide(
            pid,
            reviewer="local-owner",
            decision="APPROVED",
            reason="bad",
            expected_event_hash=event["integrity_sha256"],
        )
    path = directory / "00000000.json"
    raw = json.loads(path.read_text())
    raw["decision"] = "APPROVED"
    path.write_text(json.dumps(raw))
    assert store.validate(pid, request)["status"] == "REVIEW_INTEGRITY_FAILURE"


def test_missing_review_and_invalidation(tmp_path):
    run, workflow, request = setup(tmp_path)
    store = ReviewStore(run)
    assert store.validate("a" * 32, request)["status"] == "REVIEW_NOT_FOUND"
    event = store.create(workflow, request)
    store.decide(
        event["proposal_id"],
        reviewer="local-owner",
        decision="INVALIDATED",
        reason="workflow superseded",
        expected_event_hash=event["integrity_sha256"],
    )
    assert store.validate(event["proposal_id"], request)["status"] == "REVIEW_INVALIDATED"
