from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from vuln2action.domain import Workflow, WorkflowStep
from vuln2action.evidence.lab_readiness import verify_readiness_bundle, write_readiness_bundle
from vuln2action.reproduction.action_adapter import (
    ActionApproval,
    ActionRequest,
    canonical_hash,
    check_approval,
    propose_action,
)
from vuln2action.reproduction.image_lock import REPOSITORIES, SERVICES, validate_image_lock


def locked():
    digest = "sha256:" + "123456789abcdef0" * 4
    entries = {
        name: {
            "repository": REPOSITORIES[name],
            "digest": digest,
            "expected_version": version,
            "architecture": "linux/amd64",
            "verification_status": "VERIFIED_DIGEST",
            "verification_source": "owner-reviewed record",
            "verified_at": "2026-12-18T00:00:00Z",
            "upstream_source": "https://example.invalid/source",
            "digest_type": "OCI_IMAGE_MANIFEST",
            "software_version": version if name != "verifier" else "3.11.0",
        }
        for name, version in SERVICES.items()
    }
    for entry in entries.values():
        entry["registry_evidence"] = {
            key: entry[key]
            for key in (
                "repository",
                "digest",
                "expected_version",
                "software_version",
                "architecture",
                "digest_type",
            )
        }
        entry["registry_evidence"].update(
            media_type="application/vnd.oci.image.manifest.v1+json",
            source="https://registry.example.invalid/manifest",
            upstream_verified=True,
        )
    return {
        "services": {
            name: {"image": entry["repository"] + "@" + digest, "platform": "linux/amd64"}
            for name, entry in entries.items()
        }
    }, {"schema_version": 1, "images": entries}


def test_image_lock_valid():
    compose, lock = locked()
    assert validate_image_lock(compose, lock)["status"] == "IMAGE_LOCK_VALID"


@pytest.mark.parametrize(
    "field,value",
    [
        ("digest", None),
        ("digest", "sha256:abc"),
        ("digest", "sha256:" + "0" * 64),
        ("expected_version", "9"),
        ("verification_status", "TAG_ONLY"),
        ("verification_source", None),
    ],
)
def test_lock_invalid(field, value):
    compose, lock = locked()
    lock["images"]["vulnerable"][field] = value
    assert validate_image_lock(compose, lock)["diagnostics"]


@pytest.mark.parametrize("change", ["extra", "missing", "wrong", "tag"])
def test_compose_mismatch(change):
    compose, lock = locked()
    if change == "extra":
        compose["services"]["unknown"] = {"image": "unknown:latest"}
    elif change == "missing":
        del compose["services"]["patched"]
    elif change == "tag":
        compose["services"]["patched"]["image"] = "local/patched:2.4.51"
    else:
        compose["services"]["patched"]["image"] = "wrong@" + lock["images"]["patched"]["digest"]
    assert validate_image_lock(compose, lock)["status"] != "IMAGE_LOCK_VALID"


def request_fixture():
    workflow = Workflow(
        cve_id="CVE-2021-41773",
        provider="t5",
        lab_id="cve-2021-41773-apache",
        raw_generation="phases",
        generation_metadata={"workflow_source": "MODEL_GENERATED"},
        steps=[
            WorkflowStep(id=phase.lower(), action=phase + " step", detail=phase + " description")
            for phase in ["Explore", "Experiment", "Exploit"]
        ],
    )
    data = {
        "run_id": "20261218T123456-0123456789ab",
        "workflow_sha256": canonical_hash(workflow.model_dump(mode="json")),
        "step_id": "explore",
        "action_id": "CHECK_TARGET_HEALTH",
        "parameters": {"target": "vulnerable"},
    }
    return workflow, ActionRequest(**data)


def test_proposal_and_bound_approval():
    workflow, request = request_fixture()
    assert propose_action(workflow, request)["status"] == "ACTION_PROPOSED"
    assert check_approval(request, None) == "PENDING_REVIEW"
    now = datetime.now(UTC)
    approval = ActionApproval(
        request_sha256=canonical_hash(request.model_dump(mode="json")),
        reviewer="local-owner",
        decision="APPROVED",
        reviewed_at=now - timedelta(seconds=1),
        expires_at=now + timedelta(minutes=10),
    )
    assert check_approval(request, approval) == "APPROVED"
    changed = request.model_copy(update={"step_id": "experiment"})
    assert check_approval(changed, approval) == "APPROVAL_INVALIDATED"
    assert (
        check_approval(
            request, approval.model_copy(update={"expires_at": now - timedelta(seconds=1)})
        )
        == "APPROVAL_EXPIRED"
    )
    workflow.steps.pop()
    assert propose_action(workflow, request)["status"] == "ACTION_REJECTED"


@pytest.mark.parametrize(
    "parameters",
    [
        {"target": "google.com"},
        {"target": "127.0.0.1"},
        {"target": "vulnerable", "port": 80},
        {"target": "vulnerable", "command": "bash"},
        {"target": "../patched"},
        {},
    ],
)
def test_arbitrary_parameters_rejected(parameters):
    _, request = request_fixture()
    data = request.model_dump()
    data["parameters"] = parameters
    with pytest.raises(ValidationError):
        ActionRequest(**data)


def test_unknown_action_rejected():
    _, request = request_fixture()
    data = request.model_dump()
    data["action_id"] = "bash -c whoami"
    with pytest.raises(ValidationError):
        ActionRequest(**data)


def test_readiness_evidence_tamper_and_no_overwrite(tmp_path):
    run = tmp_path / "test-run"
    run.mkdir()
    write_readiness_bundle(run, {"status": "LAB_IMAGE_UNVERIFIED"})
    verify_readiness_bundle(run / "lab_readiness")
    with pytest.raises(FileExistsError):
        write_readiness_bundle(run, {})
    (run / "lab_readiness/lab_preflight.json").write_text("tampered")
    with pytest.raises(ValueError, match="hash mismatch"):
        verify_readiness_bundle(run / "lab_readiness")
