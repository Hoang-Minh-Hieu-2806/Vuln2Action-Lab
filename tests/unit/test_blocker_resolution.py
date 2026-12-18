"""Offline blocker lifecycle checks; all services stay non-executing."""

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier

import pytest

from tests.unit.test_action_review_store import setup
from tests.unit.test_lab_readiness import locked
from vuln2action.pipeline import action_review
from vuln2action.pipeline.action_review import ReviewStore
from vuln2action.pipeline.e2e import inspect_action_readiness
from vuln2action.reproduction.action_adapter import canonical_hash
from vuln2action.reproduction.image_lock import validate_image_lock


@pytest.fixture
def proposal(tmp_path):
    run, workflow, request = setup(tmp_path)
    store = ReviewStore(run)
    event = store.create(workflow, request)
    return store, workflow, request, event


def decide(store, event, decision="APPROVED"):
    return store.decide(
        event["proposal_id"],
        reviewer="local-owner",
        decision=decision,
        reason="Reviewed exact static request",
        expected_event_hash=event["integrity_sha256"],
    )


def assert_disabled(result):
    assert result["execution_status"] == "EXECUTION_NOT_IMPLEMENTED"


def test_canonical_json_numbers_nulls_unicode_and_order():
    assert canonical_hash({"b": None, "a": [1.0, -0.0, "Ti?ng Vi?t"]}) == canonical_hash(
        {"a": [1, 0, "Ti?ng Vi?t"], "b": None}
    )
    assert canonical_hash({"a": None}) != canonical_hash({})
    assert canonical_hash({"a": "bc"}) != canonical_hash({"ab": "c"})
    for invalid in [float("nan"), float("inf"), {1: "ambiguous key"}]:
        with pytest.raises(ValueError):
            canonical_hash(invalid)


@pytest.mark.parametrize(
    "field,value,reason",
    [
        ("workflow_sha256", "f" * 64, "WORKFLOW_HASH_MISMATCH"),
        ("registry_version", "future", "REGISTRY_VERSION_MISMATCH"),
        ("step_id", "experiment", "REQUEST_HASH_MISMATCH"),
        ("action_id", "READ_TARGET_METADATA", "REQUEST_HASH_MISMATCH"),
        ("run_id", "20261218T123457-0123456789ab", "REQUEST_HASH_MISMATCH"),
    ],
)
def test_request_changes_persist_invalidation(proposal, field, value, reason):
    store, _, request, first = proposal
    decide(store, first)
    changed = request.model_copy(update={field: value})
    assert canonical_hash(changed.model_dump(mode="json")) != first["request_hash"]
    result = ReviewStore(store.run_dir).validate(first["proposal_id"], changed)
    assert result["status"] == reason
    assert_disabled(result)
    history = store.history(first["proposal_id"])
    assert history[-1]["decision"] == "INVALIDATED"
    assert store.validate(first["proposal_id"], request)["status"] == "REVIEW_INVALIDATED"
    with pytest.raises(ValueError, match="new proposal"):
        decide(store, history[-1])


def test_target_change_and_parameter_tamper(proposal):
    store, _, request, first = proposal
    decide(store, first)
    changed = request.model_copy(
        update={"parameters": request.parameters.model_copy(update={"target": "patched"})}
    )
    result = store.validate(first["proposal_id"], changed)
    assert result["status"] == "TARGET_MISMATCH"
    assert_disabled(result)
    path = store.root / first["proposal_id"] / "00000000.json"
    record = json.loads(path.read_text())
    record["parameters_hash"] = "f" * 64
    path.write_text(json.dumps(record))
    assert store.validate(first["proposal_id"], request)["status"] == "REVIEW_INTEGRITY_FAILURE"


def test_expiry_is_persisted_and_reinitialization_cannot_renew(proposal, monkeypatch):
    store, _, request, first = proposal
    approved = decide(store, first)
    future = datetime.now(UTC) + timedelta(hours=2)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return future

    monkeypatch.setattr(action_review, "datetime", Clock)
    result = ReviewStore(store.run_dir).validate(first["proposal_id"], request)
    assert result["status"] == "REVIEW_EXPIRED"
    assert_disabled(result)
    history = store.history(first["proposal_id"])
    assert [e["decision"] for e in history] == ["PENDING", "APPROVED", "EXPIRED"]
    assert history[1] == approved
    with pytest.raises(ValueError, match="new proposal"):
        decide(store, history[-1])


@pytest.mark.parametrize("reviewer", ["", "attacker", None, 1])
def test_missing_invalid_reviewer(proposal, reviewer):
    store, _, _, first = proposal
    with pytest.raises(ValueError, match="reviewer"):
        store.decide(
            first["proposal_id"],
            reviewer=reviewer,
            decision="APPROVED",
            reason="bad",
            expected_event_hash=first["integrity_sha256"],
        )


@pytest.mark.parametrize(
    "change", ["schema", "unknown_decision", "duplicate_id", "corrupt", "parameter", "request"]
)
def test_corrupt_and_rehashed_invalid_record_fails_closed(proposal, change):
    store, _, request, first = proposal
    decide(store, first)
    path = store.root / first["proposal_id"] / "00000001.json"
    record = json.loads(path.read_text())
    if change == "schema":
        record["schema_version"] = 999
    elif change == "unknown_decision":
        record["decision"] = "EXECUTED"
    elif change == "duplicate_id":
        record["event_id"] = first["event_id"]
    elif change == "parameter":
        record["request"]["parameters"]["target"] = "patched"
    elif change == "request":
        record["request_hash"] = "0" * 64
    record.pop("integrity_sha256")
    record["integrity_sha256"] = canonical_hash(record)
    path.write_text("[]" if change == "corrupt" else json.dumps(record))
    result = store.validate(first["proposal_id"], request)
    assert result["status"] == "REVIEW_INTEGRITY_FAILURE"
    assert_disabled(result)


def test_two_reviewers_with_same_event_can_publish_only_once(proposal):
    store, _, request, first = proposal
    barrier = Barrier(2)

    def submit():
        barrier.wait()
        try:
            return decide(ReviewStore(store.run_dir), first)["decision"]
        except (ValueError, OSError):
            return "CONFLICT"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _: submit(), range(2)))
    assert sorted(outcomes) == ["APPROVED", "CONFLICT"]
    assert len(store.history(first["proposal_id"])) == 2
    assert_disabled(store.validate(first["proposal_id"], request))


def test_interrupted_atomic_publication_blocks_prior_approval(proposal, monkeypatch):
    store, _, request, first = proposal
    approved = decide(store, first)

    def interrupted(*args):
        raise OSError("mock interrupted publication")

    monkeypatch.setattr(action_review.os, "link", interrupted)
    with pytest.raises(OSError):
        decide(store, approved, "REJECTED")
    result = ReviewStore(store.run_dir).validate(first["proposal_id"], request)
    assert result["status"] == "REVIEW_INTEGRITY_FAILURE"
    assert_disabled(result)


def test_changed_reviewer_policy_invalidates(proposal):
    store, _, request, first = proposal
    decide(store, first)
    result = ReviewStore(store.run_dir, reviewer="new-owner").validate(
        first["proposal_id"], request
    )
    assert result["status"] == "REVIEW_INVALIDATED"
    assert store.history(first["proposal_id"])[-1]["reviewer"] == "new-owner"
    assert_disabled(result)


@pytest.mark.parametrize(
    "decision,images,expected",
    [
        ("MISSING", False, "BLOCKED_BOTH"),
        ("PENDING", False, "BLOCKED_BOTH"),
        ("PENDING", True, "BLOCKED_ACTION_REVIEW"),
        ("REJECTED", True, "BLOCKED_ACTION_REVIEW"),
        ("INVALIDATED", True, "BLOCKED_ACTION_REVIEW"),
        ("APPROVED", False, "BLOCKED_IMAGE_IDENTITY"),
        ("APPROVED", True, "STATIC_READINESS_COMPLETE"),
        ("EXPIRED", True, "BLOCKED_ACTION_REVIEW"),
        ("STALE", True, "BLOCKED_ACTION_REVIEW"),
    ],
)
def test_e2e_static_matrix_reloads_persisted_decisions(
    tmp_path, monkeypatch, decision, images, expected
):
    run, workflow, request = setup(tmp_path)
    store = ReviewStore(run)
    if decision != "MISSING":
        first = store.create(workflow, request)
        if decision in {"APPROVED", "EXPIRED", "STALE"}:
            decide(store, first)
        elif decision != "PENDING":
            decide(store, first, decision)
    if decision == "EXPIRED":
        future = datetime.now(UTC) + timedelta(hours=2)

        class Clock(datetime):
            @classmethod
            def now(cls, tz=None):
                return future

        monkeypatch.setattr(action_review, "datetime", Clock)
    if decision == "STALE":
        workflow.raw_generation += "changed"
    preflight = {
        "status": "LAB_ADAPTER_NOT_READY",
        "blockers": [],
        "image_lock": {"status": "IMAGE_LOCK_VALID" if images else "LAB_IMAGE_UNVERIFIED"},
    }
    result = inspect_action_readiness(run, workflow, preflight=preflight, export=True)
    assert result["readiness"] == expected
    assert result["lab_execution"] == result["reproduction_verdict"] == "NOT_RUN"
    assert_disabled(result)
    if decision != "MISSING":
        evidence = ReviewStore(run).export(first["proposal_id"])
        digest = evidence.pop("integrity_sha256")
        assert canonical_hash(evidence) == digest
        previous = None
        for event in evidence["events"]:
            digest = event.pop("integrity_sha256")
            assert canonical_hash(event) == digest
            assert event["previous_event_hash"] == previous
            previous = digest


@pytest.mark.parametrize(
    "field,value",
    [
        ("expected_version", "2.4.50"),
        ("repository", "wrong/repo"),
        ("architecture", "linux/arm64"),
        ("digest", None),
        ("digest", "sha256:broken"),
        ("digest_type", "IMAGE_CONFIG"),
        ("digest_type", "LAYER"),
        ("verification_status", "TAG_ONLY"),
        ("registry_evidence", None),
    ],
)
def test_image_identity_mismatches(field, value):
    compose, lock = locked()
    lock["images"]["vulnerable"][field] = value
    assert validate_image_lock(compose, lock)["status"] != "IMAGE_LOCK_VALID"


def test_index_requires_matching_platform_child_and_upstream_evidence():
    compose, lock = locked()
    entry = lock["images"]["vulnerable"]
    entry["digest_type"] = entry["registry_evidence"]["digest_type"] = "OCI_IMAGE_INDEX"
    entry["registry_evidence"]["media_type"] = "application/vnd.oci.image.index.v1+json"
    assert validate_image_lock(compose, lock)["status"] != "IMAGE_LOCK_VALID"
    child = "sha256:" + "abcdef0123456789" * 4
    entry["platform_manifest_digest"] = child
    entry["registry_evidence"]["platform_manifests"] = {"linux/amd64": child}
    assert validate_image_lock(compose, lock)["status"] == "IMAGE_LOCK_VALID"
    entry["registry_evidence"]["upstream_verified"] = False
    assert validate_image_lock(compose, lock)["status"] != "IMAGE_LOCK_VALID"


def test_replacement_proposal_needs_new_approval_and_retains_old_history(proposal):
    store, workflow, request, first = proposal
    decide(store, first, "INVALIDATED")
    second = store.create(workflow, request)
    preflight = {
        "status": "LAB_ADAPTER_NOT_READY",
        "blockers": [],
        "image_lock": {"status": "IMAGE_LOCK_VALID"},
    }
    pending = inspect_action_readiness(store.run_dir, workflow, preflight=preflight)
    assert pending["readiness"] == "BLOCKED_ACTION_REVIEW"
    assert_disabled(pending)
    decide(store, second)
    approved = inspect_action_readiness(store.run_dir, workflow, preflight=preflight)
    assert approved["readiness"] == "STATIC_READINESS_COMPLETE"
    assert_disabled(approved)
    assert store.history(first["proposal_id"])[-1]["decision"] == "INVALIDATED"
    assert len(approved["proposals"]) == 2


def test_other_static_failure_cannot_turn_green(proposal):
    store, workflow, _, first = proposal
    decide(store, first)
    result = inspect_action_readiness(
        store.run_dir,
        workflow,
        preflight={
            "status": "LAB_PREFLIGHT_BLOCKED",
            "blockers": ["unsafe network"],
            "image_lock": {"status": "IMAGE_LOCK_VALID"},
        },
    )
    assert result["readiness"] == "BLOCKED_STATIC_PREFLIGHT"
    assert_disabled(result)


def test_actual_image_versions_match_checked_in_compose_and_remain_blocked():
    from vuln2action.config import load_yaml
    from vuln2action.utils.filesystem import repo_path

    root = repo_path("labs", "cve-2021-41773-apache")
    compose = load_yaml(root / "docker-compose.yml")
    lock = json.loads((root / "image-lock.json").read_text())
    assert set(compose["services"]) == {"vulnerable", "patched", "verifier"}
    for service, version in [("vulnerable", "2.4.49"), ("patched", "2.4.51")]:
        assert compose["services"][service]["build"]["args"]["APACHE_VERSION_EXPECTED"] == version
        assert lock["images"][service]["expected_version"] == version
    assert all(entry["digest"] is None for entry in lock["images"].values())
    assert validate_image_lock(compose, lock)["status"] == "LAB_IMAGE_UNVERIFIED"


def test_duplicate_proposal_id_does_not_overwrite_existing(proposal, monkeypatch):
    from types import SimpleNamespace

    store, workflow, request, first = proposal
    before = store.export(first["proposal_id"])
    monkeypatch.setattr(
        action_review.uuid, "uuid4", lambda: SimpleNamespace(hex=first["proposal_id"])
    )
    with pytest.raises(FileExistsError):
        store.create(workflow, request)
    assert store.export(first["proposal_id"]) == before


def test_current_parameter_hash_mismatch_fails_closed(proposal):
    from types import SimpleNamespace

    store, _, request, first = proposal
    decide(store, first)
    # Bypass Pydantic only to exercise the service's defensive binding check.
    parameters = SimpleNamespace(
        target="vulnerable", model_dump=lambda: {"target": "vulnerable", "extra": "tampered"}
    )
    result = store.validate(
        first["proposal_id"], request.model_copy(update={"parameters": parameters})
    )
    assert result["status"] == "PARAMETER_HASH_MISMATCH"
    assert_disabled(result)
