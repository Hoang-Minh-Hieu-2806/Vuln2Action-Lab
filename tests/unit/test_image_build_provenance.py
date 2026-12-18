"""Pure source/metadata tests: no Docker, model, package manager or network."""

import json
from copy import deepcopy

import pytest

from tests.unit.test_lab_readiness import locked
from vuln2action.config import load_yaml
from vuln2action.reproduction.image_lock import validate_image_lock
from vuln2action.reproduction.image_provenance import inspect_build_provenance
from vuln2action.reproduction.lab_preflight import inspect_lab_preflight
from vuln2action.utils.filesystem import repo_path

DIGEST = "sha256:" + "123456789abcdef0" * 4


@pytest.fixture
def recipe(tmp_path):
    (tmp_path / "Dockerfile").write_text(
        "ARG APACHE_BASE_IMAGE\nFROM ${APACHE_BASE_IMAGE}\nCOPY app.py /app.py\n", encoding="utf-8"
    )
    (tmp_path / "app.py").write_text("import json\n", encoding="utf-8")
    service = {
        "image": "vuln2action/apache-41773-vulnerable@" + DIGEST,
        "build": {
            "context": ".",
            "dockerfile": "Dockerfile",
            "args": {"APACHE_BASE_IMAGE": "httpd@" + DIGEST, "APACHE_VERSION_EXPECTED": "2.4.49"},
        },
    }
    compose = {"services": {"vulnerable": service}}
    first = inspect_build_provenance(tmp_path, compose, {})["services"]["vulnerable"]
    source = {
        key: first[key]
        for key in ("dockerfile", "context", "source_files", "build_arguments", "intended_version")
    }
    source["source_commit"] = "a" * 40
    artifact = {
        "manifest_digest": DIGEST,
        "digest_type": "OCI_IMAGE_MANIFEST",
        "platform": "linux/amd64",
        "build_id": "synthetic-offline-fixture",
        "builder_id": "fixture-builder",
        "built_at": "2026-12-18T00:00:00Z",
        "provenance_source": "https://example.invalid/test-provenance",
        "source_commit": source["source_commit"],
        "source_files": deepcopy(source["source_files"]),
        "software_version": "2.4.49",
        "base_reference": "httpd@" + DIGEST,
    }
    lock = {
        "images": {
            "vulnerable": {
                "digest": DIGEST,
                "digest_type": "OCI_IMAGE_MANIFEST",
                "architecture": "linux/amd64",
                "source_identity": source,
                "artifact_identity": artifact,
            }
        }
    }
    return tmp_path, compose, lock


def inspect(recipe):
    root, compose, lock = recipe
    result = inspect_build_provenance(root, compose, lock)
    assert result["execution_status"] == "EXECUTION_NOT_IMPLEMENTED"
    return result["services"]["vulnerable"]


def test_complete_synthetic_declaration_does_not_claim_verified_contents(recipe):
    record = inspect(recipe)
    assert record["provenance_status"] == "BUILD_PROVENANCE_DECLARATION_COMPLETE"
    assert record["artifact_version_status"] == "IMAGE_CONTENT_NOT_VERIFIED"


def test_missing_dockerfile(recipe):
    root, _, _ = recipe
    (root / "Dockerfile").unlink()
    record = inspect(recipe)
    assert "BUILD_SOURCE_UNAVAILABLE_OR_UNSUPPORTED" in record["diagnostics"]
    assert record["reproducibility"] == "SOURCE_UNAVAILABLE"


@pytest.mark.parametrize(
    "base,diagnostic",
    [
        ("", "UNPINNED_BASE_IMAGE"),
        ("httpd:2.4.49", "MUTABLE_BASE_TAG"),
        ("httpd:latest", "MUTABLE_BASE_TAG"),
        ("${OWNER_BASE}", "UNPINNED_BASE_IMAGE"),
    ],
)
def test_unpinned_mutable_or_unresolved_base(recipe, base, diagnostic):
    _, compose, _ = recipe
    compose["services"]["vulnerable"]["build"]["args"]["APACHE_BASE_IMAGE"] = base
    assert diagnostic in inspect(recipe)["diagnostics"]


@pytest.mark.parametrize(
    "version,diagnostic",
    [(None, "SOFTWARE_VERSION_MISSING"), ("2.4.51", "SOFTWARE_VERSION_MISMATCH")],
)
def test_missing_or_wrong_apache_version(recipe, version, diagnostic):
    _, compose, _ = recipe
    compose["services"]["vulnerable"]["build"]["args"]["APACHE_VERSION_EXPECTED"] = version
    assert diagnostic in inspect(recipe)["diagnostics"]


def test_unspecified_python_and_no_unnecessary_dependency_lock(recipe):
    root, compose, _ = recipe
    compose["services"] = {"verifier": compose["services"].pop("vulnerable")}
    (root / "Dockerfile").write_text(
        "ARG VERIFIER_BASE_IMAGE\nFROM ${VERIFIER_BASE_IMAGE}\nCOPY app.py /app.py\n"
    )
    record = inspect_build_provenance(root, compose, {})["services"]["verifier"]
    assert "PYTHON_VERSION_MISSING" in record["diagnostics"]
    assert record["dependency_lock_status"] == "NOT_REQUIRED_STDLIB_ONLY_OR_NO_ADDED_PACKAGES"
    assert "DEPENDENCY_LOCK_MISSING" not in record["diagnostics"]


@pytest.mark.parametrize("content", ["RUN pip install requests\n", "RUN apt-get install curl\n"])
def test_missing_package_lock(recipe, content):
    root, _, _ = recipe
    with (root / "Dockerfile").open("a") as handle:
        handle.write(content)
    assert "DEPENDENCY_LOCK_MISSING" in inspect(recipe)["diagnostics"]


def test_external_python_dependency_without_lock(recipe):
    root, _, _ = recipe
    (root / "app.py").write_text("import requests\n")
    assert "DEPENDENCY_LOCK_MISSING" in inspect(recipe)["diagnostics"]


@pytest.mark.parametrize(
    "field",
    ["build_id", "builder_id", "built_at", "source_commit", "source_files", "provenance_source"],
)
def test_incomplete_build_metadata(recipe, field):
    _, _, lock = recipe
    del lock["images"]["vulnerable"]["artifact_identity"][field]
    assert "BUILD_METADATA_INCOMPLETE" in inspect(recipe)["diagnostics"]


def test_missing_source_provenance(recipe):
    _, _, lock = recipe
    del lock["images"]["vulnerable"]["source_identity"]
    assert "SOURCE_PROVENANCE_MISSING" in inspect(recipe)["diagnostics"]


@pytest.mark.parametrize(
    "field,value,reason",
    [
        ("manifest_digest", None, "BUILD_METADATA_INCOMPLETE"),
        ("manifest_digest", "sha256:" + "abcdef0123456789" * 4, "ARTIFACT_MANIFEST_MISMATCH"),
        ("platform", "linux/arm64", "ARTIFACT_MANIFEST_MISMATCH"),
        ("source_commit", "b" * 40, "ARTIFACT_SOURCE_MISMATCH"),
        ("software_version", "2.4.51", "ARTIFACT_VERSION_MISMATCH"),
        ("base_reference", "httpd:latest", "ARTIFACT_BASE_MISMATCH"),
        ("built_at", "invalid", "BUILD_METADATA_INVALID"),
    ],
)
def test_artifact_manifest_and_source_binding(recipe, field, value, reason):
    _, _, lock = recipe
    lock["images"]["vulnerable"]["artifact_identity"][field] = value
    assert reason in inspect(recipe)["diagnostics"]


def test_changed_source_file_invalidates_declared_provenance(recipe):
    root, _, _ = recipe
    (root / "app.py").write_text("import os\n")
    record = inspect(recipe)
    assert "SOURCE_MANIFEST_MISMATCH" in record["diagnostics"]
    assert "ARTIFACT_SOURCE_MISMATCH" in record["diagnostics"]


def test_index_is_distinct_from_platform_manifest():
    compose, lock = locked()
    entry = lock["images"]["vulnerable"]
    entry["digest_type"] = entry["registry_evidence"]["digest_type"] = "OCI_IMAGE_INDEX"
    entry["registry_evidence"]["media_type"] = "application/vnd.oci.image.index.v1+json"
    assert validate_image_lock(compose, lock)["status"] != "IMAGE_LOCK_VALID"
    child = "sha256:" + "abcdef0123456789" * 4
    entry["platform_manifest_digest"] = child
    entry["registry_evidence"]["platform_manifests"] = {"linux/amd64": child}
    assert validate_image_lock(compose, lock)["status"] == "IMAGE_LOCK_VALID"


def test_actual_source_and_random_canary_block_reproducibility():
    root = repo_path("labs", "cve-2021-41773-apache")
    result = inspect_build_provenance(
        root,
        load_yaml(root / "docker-compose.yml"),
        json.loads((root / "image-lock.json").read_text()),
    )
    for name in ("vulnerable", "patched"):
        record = result["services"][name]
        assert record["source_version_status"] == "SOURCE_VERSION_CONFIRMED"
        assert record["build_configuration_status"] == "BUILD_CONFIGURATION_CONFIRMED"
        assert record["reproducibility"] == "NOT_REPRODUCIBLE"
        assert "SOURCE_MANIFEST_MISMATCH" not in record["diagnostics"]
        assert record["artifact_version_status"] == "IMAGE_CONTENT_NOT_VERIFIED"
    assert (
        result["services"]["vulnerable"]["build_arguments"]
        != result["services"]["patched"]["build_arguments"]
    )
    assert result["services"]["verifier"]["intended_version"] is None
    assert result["execution_status"] == "EXECUTION_NOT_IMPLEMENTED"


def test_missing_build_metadata_blocks_preflight_even_with_declared_valid_image_lock(monkeypatch):
    monkeypatch.setattr(
        "vuln2action.reproduction.lab_preflight.validate_image_lock",
        lambda *args: {"status": "IMAGE_LOCK_VALID", "diagnostics": [], "inventory": []},
    )
    result = inspect_lab_preflight("cve-2021-41773-apache")
    assert result["image_lock"]["status"] == "LAB_IMAGE_UNVERIFIED"
    assert "BUILD_PROVENANCE_BLOCKED" in result["image_lock"]["diagnostics"]
    assert result["checks"]["docker_invoked"] is False
