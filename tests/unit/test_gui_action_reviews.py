"""GUI/API persistence and local boundary verification without live services."""

import json

import pytest

pytest.importorskip("flask")

from gui.app import create_app
from tests.unit.test_action_review_store import setup
from tests.unit.test_gui import _build_dataset
from vuln2action.pipeline.action_review import ReviewStore
from vuln2action.pipeline.e2e import E2EPipelineService


@pytest.fixture
def local_run(tmp_path):
    run, workflow, request = setup(tmp_path)
    E2EPipelineService._save(
        run, {"run_id": run.name, "workflow": workflow.model_dump(mode="json")}, []
    )
    dataset = tmp_path / "dataset"
    predictions, technique_map = _build_dataset(dataset)

    def app_factory():
        app = create_app(
            dataset,
            predictions_path=predictions,
            technique_map_path=technique_map,
            capec_xml_path=dataset / "capec.xml",
            enable_generation=False,
            enable_nvd_lookup=False,
        )
        app.config["E2E_OUTPUT_ROOT"] = str(run.parent)
        return app

    return app_factory, run, workflow, request


def test_gui_reloads_persisted_decision_across_application_restart(local_run):
    factory, run, _workflow, _request = local_run
    client = factory().test_client()
    url = f"/api/e2e/runs/{run.name}/actions"
    proposal = client.post(
        url,
        json={
            "operation": "propose",
            "step_id": "explore",
            "action_id": "CHECK_TARGET_HEALTH",
            "target": "vulnerable",
        },
    )
    assert proposal.status_code == 200
    first = proposal.json["proposals"][0]["history"][0]
    assert first["decision"] == "PENDING"
    assert proposal.json["execution_status"] == "EXECUTION_NOT_IMPLEMENTED"
    approval = client.post(
        url,
        json={
            "operation": "review",
            "proposal_id": first["proposal_id"],
            "reviewer": "local-owner",
            "decision": "APPROVED",
            "reason": "Reviewed exact proposal",
            "expected_event_hash": first["integrity_sha256"],
        },
    )
    assert approval.status_code == 200
    assert approval.json["proposals"][0]["validation"]["status"] == "APPROVED"
    assert approval.json["readiness"] == "BLOCKED_IMAGE_IDENTITY"
    restarted = factory().test_client()
    assert restarted.get(url).json["proposals"][0]["history"][-1]["decision"] == "APPROVED"
    html = restarted.get(f"/demo/runs/{run.name}/actions")
    assert html.status_code == 200
    for text in [
        first["proposal_id"],
        first["request_hash"],
        "APPROVED",
        "NOT EXECUTED",
        "Immutable review history",
    ]:
        assert text in html.text
    # A later persisted rejection must override the earlier browser result.
    store = ReviewStore(run)
    latest = store.history(first["proposal_id"])[-1]
    store.decide(
        first["proposal_id"],
        reviewer="local-owner",
        decision="REJECTED",
        reason="New evidence",
        expected_event_hash=latest["integrity_sha256"],
    )
    rejected = restarted.get(url)
    assert rejected.json["proposals"][0]["validation"]["status"] == "REVIEW_REJECTED"
    assert rejected.json["execution_status"] == "EXECUTION_NOT_IMPLEMENTED"
    disabled = restarted.post(f"/api/e2e/runs/{run.name}/approve")
    assert disabled.status_code == 409
    assert disabled.json["execution_status"] == "EXECUTION_NOT_IMPLEMENTED"
    assert (run / "action_review_evidence" / approval.json["review_evidence_file"]).is_file()


@pytest.mark.parametrize(
    "kwargs",
    [
        {"environ_overrides": {"REMOTE_ADDR": "192.0.2.1"}},
        {"headers": {"Host": "evil.example"}},
        {"headers": {"Origin": "https://evil.example"}},
        {"headers": {"Sec-Fetch-Site": "cross-site"}},
    ],
)
def test_review_local_boundary(local_run, kwargs):
    factory, run, _, _ = local_run
    response = factory().test_client().get(f"/api/e2e/runs/{run.name}/actions", **kwargs)
    assert response.status_code == 403
    assert response.json["execution_status"] == "EXECUTION_NOT_IMPLEMENTED"


def test_review_api_rejects_arbitrary_fields_and_corrupt_storage(local_run):
    factory, run, workflow, request = local_run
    client = factory().test_client()
    url = f"/api/e2e/runs/{run.name}/actions"
    response = client.post(
        url,
        json={
            "operation": "propose",
            "step_id": "explore",
            "action_id": "CHECK_TARGET_HEALTH",
            "target": "vulnerable",
            "command": "arbitrary",
        },
    )
    assert response.status_code == 409
    store = ReviewStore(run)
    first = store.create(workflow, request)
    path = store.root / first["proposal_id"] / "00000000.json"
    path.write_text(json.dumps({"corrupt": True}))
    response = client.get(url)
    assert response.status_code == 409
    assert response.json["execution_status"] == "EXECUTION_NOT_IMPLEMENTED"
