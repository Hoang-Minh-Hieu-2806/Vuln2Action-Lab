"""Owner evidence intake uses synthetic manifests and temporary local storage only."""

import base64
import hashlib
import json
import shutil
from copy import deepcopy
from datetime import UTC, datetime

import pytest

from vuln2action.config import load_yaml
from vuln2action.reproduction.action_adapter import canonical_hash
from vuln2action.reproduction.lab_preflight import inspect_lab_preflight
from vuln2action.reproduction.owner_evidence import (
    OwnerEvidenceStore,
    _no_secrets,
    verify_owner_packet,
)
from vuln2action.utils.filesystem import repo_path

LAB = repo_path("labs", "cve-2021-41773-apache")
HEX = "123456789abcdef0" * 4
BASE = "sha256:" + HEX


@pytest.fixture
def intake(tmp_path):
    lab = tmp_path / "cve-2021-41773-apache"
    for relative in (
        "lab.yaml",
        "docker-compose.yml",
        "image-lock.json",
        "target/Dockerfile",
        "target/httpd.conf",
        "validation/Dockerfile",
        "validation/verifier.py",
    ):
        target = lab / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(LAB / relative, target)
    compose = load_yaml(lab / "docker-compose.yml")
    lock = json.loads((lab / "image-lock.json").read_text(encoding="utf-8"))
    return lab, compose, lock, OwnerEvidenceStore(lab)


def packet(intake, service="vulnerable", with_manifest=True):
    _, _, lock, _ = intake
    source = lock["images"][service]["source_identity"]
    config = "sha256:" + "abcdef0123456789" * 4
    raw = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"digest": config, "mediaType": "application/vnd.oci.image.config.v1+json"},
            "layers": [],
        },
        separators=(",", ":"),
    ).encode()
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    now = datetime.now(UTC).isoformat()
    base = "docker.io/library/" + ("python" if service == "verifier" else "httpd") + "@" + BASE
    args = (
        {"VERIFIER_BASE_IMAGE": base}
        if service == "verifier"
        else {
            "APACHE_BASE_IMAGE": base,
            "APACHE_VERSION_EXPECTED": source["intended_version"],
            "V2A_LAB_RUN_ID": "synthetic-test",
        }
    )
    assertion = {
        "registry_hostname": "docker.io",
        "repository": lock["images"][service]["repository"],
        "manifest_digest": digest,
        "digest_type": "OCI_IMAGE_MANIFEST",
        "platform": "linux/amd64",
        "platform_manifest_digest": digest,
        "config_digest": config,
        "base_reference": base,
        "base_digest": BASE,
        "intended_version": source["intended_version"],
        "observed_version": "3.12.9" if service == "verifier" else source["intended_version"],
        "dockerfile": source["dockerfile"],
        "dockerfile_sha256": source["source_files"][source["dockerfile"]],
        "build_context_sha256": canonical_hash(source["source_files"]),
        "build_source_commit": source["source_commit"],
        "build_arguments": args,
        "built_at": now,
        "builder_id": "synthetic-builder",
        "ci_run_id": "synthetic-run",
        "evidence_source": "https://example.invalid/owner/synthetic",
        "collected_at": now,
    }
    result = {"schema_version": 1, "service": service, "owner_assertion": assertion}
    if with_manifest:
        result["registry_metadata"] = {
            "source": "https://example.invalid/registry/synthetic",
            "collected_at": now,
            "media_type": "application/vnd.oci.image.manifest.v1+json",
            "manifest_digest": digest,
            "manifest_b64": base64.b64encode(raw).decode(),
        }
    return result


def import_packet(intake, payload, tmp_path):
    _lab, compose, lock, store = intake
    path = tmp_path / "owner.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return store.import_file(path, compose, lock)


def test_owner_intake_persists_and_reloads_without_promoting_assertion(intake, tmp_path):
    record = import_packet(intake, packet(intake), tmp_path)
    store = OwnerEvidenceStore(intake[0])
    current = store.latest("vulnerable", intake[1], intake[2])
    assert record["verification"] == current
    assert current["level"] == "STRUCTURE_VALIDATED"
    assert current["required_level"] == "INDEPENDENTLY_CORROBORATED"
    assert "INDEPENDENT_REGISTRY_QUERY" in current["missing"]
    assert store.history("vulnerable")[0]["integrity_sha256"] == record["integrity_sha256"]
    assert current["execution_status"] == "EXECUTION_NOT_IMPLEMENTED"


def test_assertion_without_raw_manifest_stays_owner_asserted(intake):
    payload = packet(intake, with_manifest=False)
    assert (
        verify_owner_packet(payload, intake[0], intake[1], intake[2])["level"] == "OWNER_ASSERTED"
    )


def test_secret_field_filter_allows_standard_authors_annotation():
    _no_secrets({"org.opencontainers.image.authors": "project owner"})
    with pytest.raises(ValueError, match="SECRET_FIELD_REJECTED"):
        _no_secrets({"api_key": "do-not-store"})


def test_inspected_head_is_a_compatible_source_claim_not_build_proof(intake):
    payload = packet(intake)
    payload["owner_assertion"]["build_source_commit"] = intake[2]["images"]["vulnerable"][
        "source_identity"
    ]["inspected_head"]
    result = verify_owner_packet(payload, intake[0], intake[1], intake[2])
    assert result["level"] == "STRUCTURE_VALIDATED"
    assert "TRUSTED_BUILD_ATTESTATION_VERIFICATION" in result["missing"]


def test_index_descriptor_is_not_platform_manifest_or_config_proof(intake):
    payload = packet(intake)
    child = "sha256:" + "abcdef0123456789" * 4
    raw = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": child,
                    "size": 123,
                    "platform": {"os": "linux", "architecture": "amd64"},
                }
            ],
        },
        separators=(",", ":"),
    ).encode()
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    payload["owner_assertion"].update(
        manifest_digest=digest,
        digest_type="OCI_IMAGE_INDEX",
        platform_manifest_digest=child,
        config_digest=None,
    )
    payload["registry_metadata"].update(
        manifest_digest=digest,
        media_type="application/vnd.oci.image.index.v1+json",
        manifest_b64=base64.b64encode(raw).decode(),
    )
    result = verify_owner_packet(payload, intake[0], intake[1], intake[2])
    assert result["level"] == "STRUCTURE_VALIDATED"
    assert "PLATFORM_MANIFEST_BYTES" in result["missing"]
    payload["owner_assertion"]["platform"] = "linux/arm64"
    with pytest.raises(ValueError, match="PLATFORM_MANIFEST_MISMATCH"):
        verify_owner_packet(payload, intake[0], intake[1], intake[2])


@pytest.mark.parametrize(
    "change,reason",
    [
        (lambda p: p.update(schema_version=2), "INVALID_OWNER_EVIDENCE_SCHEMA"),
        (lambda p: p.update(password="secret"), "SECRET_FIELD_REJECTED"),
        (
            lambda p: p["owner_assertion"].update(manifest_digest="sha256:bad"),
            "INVALID_MANIFEST_DIGEST",
        ),
        (lambda p: p["owner_assertion"].update(repository="other/image"), "REPOSITORY_MISMATCH"),
        (
            lambda p: p["owner_assertion"].update(platform="windows/amd64"),
            "INVALID_PLATFORM_MANIFEST",
        ),
        (
            lambda p: p["owner_assertion"].update(dockerfile_sha256="0" * 64),
            "DOCKERFILE_HASH_MISMATCH",
        ),
        (
            lambda p: p["owner_assertion"].update(build_source_commit="0" * 40),
            "BUILD_SOURCE_COMMIT_MISMATCH",
        ),
        (lambda p: p["owner_assertion"].update(base_digest=""), "BASE_DIGEST_MISSING_OR_MISMATCH"),
        (
            lambda p: p["owner_assertion"]["build_arguments"].update(
                APACHE_BASE_IMAGE="httpd:latest"
            ),
            "BUILD_ARGUMENT_MISMATCH",
        ),
        (
            lambda p: p["owner_assertion"].update(observed_version="2.4.51"),
            "OBSERVED_VERSION_MISMATCH",
        ),
        (
            lambda p: p["registry_metadata"].update(manifest_b64=base64.b64encode(b"{}").decode()),
            "REGISTRY_MANIFEST_HASH_MISMATCH",
        ),
    ],
)
def test_rejects_wrong_evidence(intake, change, reason):
    payload = packet(intake)
    change(payload)
    with pytest.raises(ValueError, match=reason):
        verify_owner_packet(payload, intake[0], intake[1], intake[2])


def test_verifier_version_remains_unverified_without_artifact_evidence(intake):
    payload = packet(intake, "verifier")
    payload["owner_assertion"]["observed_version"] = None
    result = verify_owner_packet(payload, intake[0], intake[1], intake[2])
    assert result["level"] == "STRUCTURE_VALIDATED"
    assert "INDEPENDENT_VERSION_CORROBORATION" in result["missing"]


def test_duplicate_conflict_and_tamper_fail_closed(intake, tmp_path):
    payload = packet(intake)
    import_packet(intake, payload, tmp_path)
    with pytest.raises(ValueError, match="DUPLICATE_OWNER_EVIDENCE"):
        import_packet(intake, payload, tmp_path)
    conflicting = deepcopy(payload)
    conflicting["owner_assertion"]["ci_run_id"] = "different"
    with pytest.raises(ValueError, match="CONFLICTING_OWNER_EVIDENCE"):
        import_packet(intake, conflicting, tmp_path)
    record_path = intake[3].root / "vulnerable" / "00000000.json"
    text = record_path.read_text(encoding="utf-8")
    record_path.write_text(text.replace("synthetic-builder", "altered-builder"), encoding="utf-8")
    with pytest.raises(ValueError, match="EVIDENCE_INTEGRITY_FAILURE"):
        intake[3].history("vulnerable")


def test_same_base_for_apache_variants_is_rejected(intake, tmp_path):
    import_packet(intake, packet(intake), tmp_path)
    with pytest.raises(ValueError, match="APACHE_VARIANTS_SHARE_BASE_DIGEST"):
        import_packet(intake, packet(intake, "patched"), tmp_path)


def test_duplicate_event_file_and_corrupt_json_fail_closed(intake, tmp_path):
    import_packet(intake, packet(intake), tmp_path)
    directory = intake[3].root / "vulnerable"
    original = directory / "00000000.json"
    (directory / "00000001.json").write_bytes(original.read_bytes())
    with pytest.raises(ValueError, match="EVIDENCE_INTEGRITY_FAILURE"):
        intake[3].history("vulnerable")
    (directory / "00000001.json").unlink()
    original.write_text("{corrupt", encoding="utf-8")
    with pytest.raises(ValueError, match="EVIDENCE_INTEGRITY_FAILURE"):
        intake[3].history("vulnerable")


def test_interrupted_write_blocks_and_export_is_run_scoped(intake, tmp_path):
    import_packet(intake, packet(intake), tmp_path)
    run = tmp_path / "run-1"
    run.mkdir()
    exported = intake[3].export(run, intake[1], intake[2])
    assert exported.parent == run / "owner_image_evidence"
    assert (
        json.loads(exported.read_text(encoding="utf-8"))["execution_status"]
        == "EXECUTION_NOT_IMPLEMENTED"
    )
    (intake[3].root / "vulnerable" / ".writing").mkdir()
    with pytest.raises(ValueError, match="EVIDENCE_INTEGRITY_FAILURE"):
        intake[3].latest("vulnerable", intake[1], intake[2])


def test_preflight_remains_blocked_with_owner_assertion(intake, tmp_path):
    import_packet(intake, packet(intake), tmp_path)
    result = inspect_lab_preflight("cve-2021-41773-apache", intake[0].parent)
    assert result["status"] == "LAB_IMAGE_UNVERIFIED"
    assert result["owner_evidence"]["vulnerable"]["level"] == "STRUCTURE_VALIDATED"
    assert result["image_lock"]["status"] == "LAB_IMAGE_UNVERIFIED"
    assert result["checks"]["docker_invoked"] is False
