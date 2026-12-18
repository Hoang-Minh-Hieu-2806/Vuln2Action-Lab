"""Local, offline owner-image evidence intake. Assertions never authenticate an image."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from vuln2action.reproduction.action_adapter import canonical_hash
from vuln2action.reproduction.image_lock import DIGEST, MANIFEST_TYPES, PLATFORM, REPOSITORIES
from vuln2action.reproduction.image_provenance import inspect_build_provenance

HEX = re.compile(r"[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
HOST = re.compile(r"[a-z0-9][a-z0-9.-]*(?::[0-9]{2,5})?\Z")
LEVELS = (
    "OWNER_ASSERTED",
    "STRUCTURE_VALIDATED",
    "REGISTRY_METADATA_VERIFIED",
    "BUILD_PROVENANCE_VERIFIED",
    "SIGNATURE_VERIFIED",
    "INDEPENDENTLY_CORROBORATED",
)
REQUIRED_LEVEL = "INDEPENDENTLY_CORROBORATED"


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Assertion(StrictModel):
    registry_hostname: str
    repository: str
    manifest_digest: str
    digest_type: str
    platform: str
    platform_manifest_digest: str
    config_digest: str | None = None
    base_reference: str
    base_digest: str
    intended_version: str | None
    observed_version: str | None
    dockerfile: str
    dockerfile_sha256: str
    build_context_sha256: str
    build_source_commit: str
    build_arguments: dict[str, str]
    built_at: str | None = None
    builder_id: str | None = None
    ci_run_id: str | None = None
    evidence_source: str
    collected_at: str


class RegistryMetadata(StrictModel):
    source: str
    collected_at: str
    media_type: str
    manifest_digest: str
    manifest_b64: str = Field(max_length=2_800_000)


class CIBuildEvidence(StrictModel):
    source: str
    collected_at: str
    subject_digest: str
    source_commit: str
    build_context_sha256: str
    base_digest: str
    observed_version: str | None
    build_arguments: dict[str, str]
    build_id: str
    builder_id: str


class CryptographicEvidence(StrictModel):
    reference: str
    subject_digest: str
    trusted_identity: str
    issuer_or_key_fingerprint: str
    verification_record: str
    collected_at: str


class OwnerImageEvidence(StrictModel):
    schema_version: Literal[1]
    service: Literal["vulnerable", "patched", "verifier"]
    owner_assertion: Assertion
    registry_metadata: RegistryMetadata | None = None
    ci_build_evidence: CIBuildEvidence | None = None
    cryptographic_evidence: CryptographicEvidence | None = None


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def _time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None or parsed > datetime.now(UTC):
        raise ValueError("INVALID_EVIDENCE_TIMESTAMP")
    return parsed


def _no_secrets(value: object) -> None:
    if isinstance(value, dict):
        if any(
            re.search(
                r"secret|password|credential|private.?key|access.?token|api.?key|bearer|authorization|(^|[._-])auth([._-]|$)",
                key,
                re.IGNORECASE,
            )
            for key in value
        ):
            raise ValueError("SECRET_FIELD_REJECTED")
        for child in value.values():
            _no_secrets(child)
    elif isinstance(value, list):
        for child in value:
            _no_secrets(child)
    elif isinstance(value, str) and (
        "-----BEGIN PRIVATE KEY-----" in value or re.search(r"https?://[^/@\s]+:[^/@\s]+@", value)
    ):
        raise ValueError("SECRET_VALUE_REJECTED")


def _manifest(metadata: RegistryMetadata, assertion: Assertion) -> None:
    if (
        metadata.manifest_digest != assertion.manifest_digest
        or metadata.media_type != MANIFEST_TYPES[assertion.digest_type]
    ):
        raise ValueError("REGISTRY_MANIFEST_MISMATCH")
    try:
        raw = base64.b64decode(metadata.manifest_b64, validate=True)
        document = json.loads(raw, object_pairs_hook=_unique_object)
    except (binascii.Error, ValueError, TypeError) as exc:
        raise ValueError("INVALID_REGISTRY_MANIFEST") from exc
    if not isinstance(document, dict) or not raw or len(raw) > 2_000_000:
        raise ValueError("INVALID_REGISTRY_MANIFEST")
    _no_secrets(document)
    if "sha256:" + hashlib.sha256(raw).hexdigest() != assertion.manifest_digest:
        raise ValueError("REGISTRY_MANIFEST_HASH_MISMATCH")
    if document.get("mediaType") != metadata.media_type or document.get("schemaVersion") != 2:
        raise ValueError("REGISTRY_MANIFEST_MISMATCH")
    if assertion.digest_type in {"OCI_IMAGE_INDEX", "DOCKER_MANIFEST_LIST"}:
        if not isinstance(document.get("manifests"), list):
            raise ValueError("INVALID_REGISTRY_MANIFEST")
        child_type = (
            MANIFEST_TYPES["OCI_IMAGE_MANIFEST"]
            if assertion.digest_type == "OCI_IMAGE_INDEX"
            else MANIFEST_TYPES["DOCKER_IMAGE_MANIFEST"]
        )
        selected = [
            item
            for item in document.get("manifests", [])
            if isinstance(item, dict)
            and item.get("digest") == assertion.platform_manifest_digest
            and item.get("mediaType") == child_type
            and type(item.get("size")) is int
            and item["size"] > 0
            and isinstance(item.get("platform"), dict)
            and "/".join(str(item["platform"].get(k, "")) for k in ("os", "architecture"))
            + ("/" + item["platform"]["variant"] if item["platform"].get("variant") else "")
            == assertion.platform
        ]
        if len(selected) != 1:
            raise ValueError("PLATFORM_MANIFEST_MISMATCH")
    elif (
        assertion.platform_manifest_digest != assertion.manifest_digest
        or not isinstance(document.get("config"), dict)
        or document.get("config", {}).get("digest") != assertion.config_digest
        or document.get("config", {}).get("mediaType")
        != (
            "application/vnd.oci.image.config.v1+json"
            if assertion.digest_type == "OCI_IMAGE_MANIFEST"
            else "application/vnd.docker.container.image.v1+json"
        )
        or not isinstance(document.get("layers"), list)
    ):
        raise ValueError("PLATFORM_MANIFEST_MISMATCH")


def verify_owner_packet(packet: dict, lab_dir: Path, compose: dict, lock: dict) -> dict:
    """Validate submitted assertions against current source; never promote them to registry proof."""
    _no_secrets(packet)
    try:
        evidence = OwnerImageEvidence.model_validate(packet)
    except ValidationError as exc:
        raise ValueError("INVALID_OWNER_EVIDENCE_SCHEMA") from exc
    service = evidence.service
    claim = evidence.owner_assertion
    source = lock["images"][service]["source_identity"]
    observed = inspect_build_provenance(lab_dir, compose, lock)["services"][service]
    if not HOST.fullmatch(claim.registry_hostname):
        raise ValueError("REGISTRY_IDENTITY_MISMATCH")
    if claim.repository != REPOSITORIES[service]:
        raise ValueError("REPOSITORY_MISMATCH")
    if claim.digest_type not in MANIFEST_TYPES or not DIGEST.fullmatch(claim.manifest_digest):
        raise ValueError("INVALID_MANIFEST_DIGEST")
    if (
        not DIGEST.fullmatch(claim.platform_manifest_digest)
        or not PLATFORM.fullmatch(claim.platform)
        or not claim.platform.startswith("linux/")
    ):
        raise ValueError("INVALID_PLATFORM_MANIFEST")
    if claim.config_digest is not None and not DIGEST.fullmatch(claim.config_digest):
        raise ValueError("INVALID_CONFIG_DIGEST")
    if (
        not DIGEST.fullmatch(claim.base_digest)
        or claim.base_reference.rsplit("@", 1)[-1] != claim.base_digest
    ):
        raise ValueError("BASE_DIGEST_MISSING_OR_MISMATCH")
    expected_base = "httpd" if service != "verifier" else "python"
    if claim.base_reference.split("@", 1)[0] not in {
        expected_base,
        "docker.io/library/" + expected_base,
    }:
        raise ValueError("BASE_REPOSITORY_MISMATCH")
    if claim.dockerfile != source["dockerfile"] or claim.dockerfile != observed.get("dockerfile"):
        raise ValueError("DOCKERFILE_MISMATCH")
    if claim.dockerfile_sha256 != source["source_files"][claim.dockerfile] or not HEX.fullmatch(
        claim.dockerfile_sha256
    ):
        raise ValueError("DOCKERFILE_HASH_MISMATCH")
    context_hash = canonical_hash(source["source_files"]).removeprefix("sha256:")
    if (
        claim.build_context_sha256 != context_hash
        or observed.get("source_files") != source["source_files"]
    ):
        raise ValueError("BUILD_CONTEXT_MISMATCH")
    if not COMMIT.fullmatch(claim.build_source_commit) or claim.build_source_commit not in {
        source["source_commit"],
        source.get("inspected_head"),
    }:
        raise ValueError("BUILD_SOURCE_COMMIT_MISMATCH")
    if claim.intended_version != source["intended_version"]:
        raise ValueError("INTENDED_VERSION_MISMATCH")
    if service != "verifier" and claim.observed_version != source["intended_version"]:
        raise ValueError("OBSERVED_VERSION_MISMATCH")
    if (
        service == "verifier"
        and claim.observed_version is not None
        and not re.fullmatch(r"\d+\.\d+\.\d+", claim.observed_version)
    ):
        raise ValueError("PYTHON_VERSION_UNVERIFIED")
    expected_args = source["build_arguments"]
    if set(claim.build_arguments) != set(expected_args):
        raise ValueError("BUILD_ARGUMENT_MISMATCH")
    base_arg = "VERIFIER_BASE_IMAGE" if service == "verifier" else "APACHE_BASE_IMAGE"
    if (
        claim.build_arguments[base_arg] != claim.base_reference
        or claim.build_arguments.get("APACHE_VERSION_EXPECTED", source["intended_version"])
        != source["intended_version"]
    ):
        raise ValueError("BUILD_ARGUMENT_MISMATCH")
    if any(not value or "${" in value for value in claim.build_arguments.values()):
        raise ValueError("UNRESOLVED_BUILD_ARGUMENT")
    if service != "verifier" and (
        "ARG APACHE_BASE_IMAGE" not in (lab_dir / claim.dockerfile).read_text(encoding="utf-8")
        or "FROM ${APACHE_BASE_IMAGE}"
        not in (lab_dir / claim.dockerfile).read_text(encoding="utf-8")
        or "ARG APACHE_VERSION_EXPECTED"
        not in (lab_dir / claim.dockerfile).read_text(encoding="utf-8")
        or "${APACHE_VERSION_EXPECTED}"
        not in (lab_dir / claim.dockerfile).read_text(encoding="utf-8")
    ):
        raise ValueError("APACHE_BASE_ARGUMENT_NOT_CONSUMED")
    _time(claim.collected_at)
    if claim.built_at:
        _time(claim.built_at)
    if not claim.evidence_source.startswith("https://"):
        raise ValueError("EVIDENCE_SOURCE_INVALID")
    missing = []
    if service == "verifier" and claim.observed_version is None:
        missing.append("PYTHON_VERSION_MISSING")
    if evidence.registry_metadata is None:
        missing.append("REGISTRY_MANIFEST_BYTES")
    else:
        _time(evidence.registry_metadata.collected_at)
        if not evidence.registry_metadata.source.startswith("https://"):
            raise ValueError("REGISTRY_SOURCE_INVALID")
        _manifest(evidence.registry_metadata, claim)
        if claim.digest_type in {"OCI_IMAGE_INDEX", "DOCKER_MANIFEST_LIST"}:
            missing.append("PLATFORM_MANIFEST_BYTES")
        missing.append("CONFIG_BLOB_OR_TRUSTED_PLATFORM_EVIDENCE")
    if evidence.ci_build_evidence is None:
        missing.append("CI_BUILD_PROVENANCE")
    else:
        ci = evidence.ci_build_evidence
        _time(ci.collected_at)
        if not ci.source.startswith("https://") or any(
            (
                ci.subject_digest != claim.manifest_digest,
                ci.source_commit != claim.build_source_commit,
                ci.build_context_sha256 != claim.build_context_sha256,
                ci.base_digest != claim.base_digest,
                ci.observed_version != claim.observed_version,
                ci.build_arguments != claim.build_arguments,
                ci.build_id != claim.ci_run_id,
                ci.builder_id != claim.builder_id,
            )
        ):
            raise ValueError("CI_BUILD_EVIDENCE_CONFLICT")
    if evidence.cryptographic_evidence is None:
        missing.append("TRUSTED_SIGNATURE_OR_ATTESTATION")
    else:
        crypto = evidence.cryptographic_evidence
        _time(crypto.collected_at)
        if crypto.subject_digest != claim.manifest_digest:
            raise ValueError("SIGNATURE_SUBJECT_MISMATCH")
    missing.extend(
        (
            "INDEPENDENT_REGISTRY_QUERY",
            "TRUSTED_BUILD_ATTESTATION_VERIFICATION",
            "TRUSTED_SIGNATURE_VERIFICATION",
            "INDEPENDENT_VERSION_CORROBORATION",
        )
    )
    return {
        "service": service,
        "level": "STRUCTURE_VALIDATED" if evidence.registry_metadata else "OWNER_ASSERTED",
        "required_level": REQUIRED_LEVEL,
        "missing": missing,
        "evidence_sha256": canonical_hash(evidence.model_dump(mode="json")),
        "execution_status": "EXECUTION_NOT_IMPLEMENTED",
    }


class OwnerEvidenceStore:
    """Append-only local history; a corrupt or interrupted store fails closed."""

    def __init__(self, lab_dir: Path, root: Path | None = None):
        self.lab_dir = Path(lab_dir).resolve()
        self.root = (
            Path(root)
            if root is not None
            else self.lab_dir.parent / ".owner_evidence" / self.lab_dir.name
        )
        if (
            self.root.is_symlink()
            or self.root.parent.is_symlink()
            or not self.root.resolve().is_relative_to(self.lab_dir.parent.resolve())
            or self.root.resolve().is_relative_to(self.lab_dir)
        ):
            raise ValueError("UNSAFE_EVIDENCE_STORE")

    def _directory(self, service: str) -> Path:
        if service not in REPOSITORIES:
            raise ValueError("UNKNOWN_IMAGE_SERVICE")
        directory = self.root / service
        if directory.is_symlink() or self.root.is_symlink():
            raise ValueError("UNSAFE_EVIDENCE_STORE")
        return directory

    @contextmanager
    def _lock(self, directory: Path):
        marker = directory / ".writing"
        marker.mkdir()
        try:
            yield
        finally:
            marker.rmdir()

    def history(self, service: str, *, locked: bool = False) -> list[dict]:
        directory = self._directory(service)
        if not directory.exists():
            return []
        if (directory / ".writing").exists() and not locked or list(directory.glob("*.tmp")):
            raise ValueError("EVIDENCE_INTEGRITY_FAILURE")
        files = sorted(directory.iterdir())
        files = [p for p in files if p.name != ".writing"]
        records = []
        previous = None
        ids = set()
        for index, path in enumerate(files):
            if path.is_symlink() or path.name != f"{index:08d}.json":
                raise ValueError("EVIDENCE_INTEGRITY_FAILURE")
            try:
                record = json.loads(
                    path.read_text(encoding="utf-8"), object_pairs_hook=_unique_object
                )
                integrity = record.pop("integrity_sha256")
                packet = record["packet"]
                if (
                    record["schema_version"] != 1
                    or record["service"] != service
                    or record["sequence"] != index
                    or record["previous_hash"] != previous
                    or record["event_id"] in ids
                    or not re.fullmatch(r"[0-9a-f]{32}", record["event_id"])
                    or record["evidence_sha256"] != canonical_hash(packet)
                    or integrity != canonical_hash(record)
                    or record["verification"]["evidence_sha256"] != record["evidence_sha256"]
                ):
                    raise ValueError()
                _time(record["created_at"])
            except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
                raise ValueError("EVIDENCE_INTEGRITY_FAILURE") from exc
            ids.add(record["event_id"])
            previous = integrity
            records.append({**record, "integrity_sha256": integrity})
        if not locked and (directory / ".writing").exists():
            raise ValueError("EVIDENCE_INTEGRITY_FAILURE")
        return records

    def import_file(self, path: Path, compose: dict, lock: dict) -> dict:
        path = Path(path)
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 2_500_000:
            raise ValueError("UNSAFE_EVIDENCE_FILE")
        try:
            packet = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
        except (OSError, ValueError, UnicodeError) as exc:
            raise ValueError("INVALID_OWNER_EVIDENCE_JSON") from exc
        if not isinstance(packet, dict):
            raise TypeError("INVALID_OWNER_EVIDENCE_SCHEMA")
        verification = verify_owner_packet(packet, self.lab_dir, compose, lock)
        packet = OwnerImageEvidence.model_validate(packet).model_dump(mode="json")
        service = verification["service"]
        self.root.mkdir(parents=True, exist_ok=True)
        directory = self._directory(service)
        directory.mkdir(exist_ok=True)
        with self._lock(directory):
            history = self.history(service, locked=True)
            if any(item["evidence_sha256"] == verification["evidence_sha256"] for item in history):
                raise ValueError("DUPLICATE_OWNER_EVIDENCE")
            if history and history[-1]["packet"]["owner_assertion"] != packet["owner_assertion"]:
                raise ValueError("CONFLICTING_OWNER_EVIDENCE")
            if service in {"vulnerable", "patched"}:
                other = "patched" if service == "vulnerable" else "vulnerable"
                other_history = self.history(other)
                if (
                    other_history
                    and other_history[-1]["packet"]["owner_assertion"]["base_digest"]
                    == packet["owner_assertion"]["base_digest"]
                ):
                    raise ValueError("APACHE_VARIANTS_SHARE_BASE_DIGEST")
            record = {
                "schema_version": 1,
                "event_id": uuid.uuid4().hex,
                "service": service,
                "sequence": len(history),
                "previous_hash": history[-1]["integrity_sha256"] if history else None,
                "created_at": datetime.now(UTC).isoformat(),
                "packet": packet,
                "evidence_sha256": verification["evidence_sha256"],
                "verification": verification,
            }
            record["integrity_sha256"] = canonical_hash(record)
            temporary = directory / (uuid.uuid4().hex + ".tmp")
            with temporary.open("x", encoding="utf-8") as handle:
                json.dump(record, handle, ensure_ascii=False, sort_keys=True, allow_nan=False)
                handle.flush()
                os.fsync(handle.fileno())
            os.link(temporary, directory / f"{len(history):08d}.json")
            temporary.unlink()
            return record

    def latest(self, service: str, compose: dict, lock: dict) -> dict:
        records = self.history(service)
        if not records:
            return {
                "service": service,
                "level": "NO_EVIDENCE",
                "required_level": REQUIRED_LEVEL,
                "missing": ["OWNER_EVIDENCE_MISSING"],
                "execution_status": "EXECUTION_NOT_IMPLEMENTED",
            }
        current = verify_owner_packet(records[-1]["packet"], self.lab_dir, compose, lock)
        if current != records[-1]["verification"]:
            raise ValueError("EVIDENCE_INTEGRITY_FAILURE")
        return current

    def export(self, run_dir: Path, compose: dict, lock: dict) -> Path:
        run_dir = Path(run_dir)
        if run_dir.is_symlink() or not run_dir.is_dir():
            raise ValueError("UNSAFE_RUN_DIRECTORY")
        payload = {
            name: {"history": self.history(name), "current": self.latest(name, compose, lock)}
            for name in REPOSITORIES
        }
        payload["execution_status"] = "EXECUTION_NOT_IMPLEMENTED"
        payload["integrity_sha256"] = canonical_hash(payload)
        directory = run_dir / "owner_image_evidence"
        if directory.is_symlink():
            raise ValueError("UNSAFE_RUN_DIRECTORY")
        directory.mkdir(exist_ok=True)
        target = directory / (uuid.uuid4().hex + ".json")
        with target.open("x", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, sort_keys=True, allow_nan=False)
            handle.flush()
            os.fsync(handle.fileno())
        return target


def main(argv: list[str] | None = None) -> int:
    """Local file intake only; no HTTP endpoint, registry access or image operation."""
    import argparse

    from vuln2action.config import load_yaml
    from vuln2action.utils.filesystem import repo_path

    parser = argparse.ArgumentParser(description="Offline owner image evidence intake")
    parser.add_argument("operation", choices=("import", "status", "export"))
    parser.add_argument("--lab-dir", type=Path, default=repo_path("labs", "cve-2021-41773-apache"))
    parser.add_argument("--file", type=Path)
    parser.add_argument("--run-dir", type=Path)
    args = parser.parse_args(argv)
    lab_dir = args.lab_dir.resolve()
    compose = load_yaml(lab_dir / "docker-compose.yml")
    lock = json.loads((lab_dir / "image-lock.json").read_text(encoding="utf-8"))
    store = OwnerEvidenceStore(lab_dir)
    if args.operation == "import":
        if args.file is None:
            parser.error("--file is required for import")
        result = store.import_file(args.file, compose, lock)["verification"]
    elif args.operation == "export":
        if args.run_dir is None:
            parser.error("--run-dir is required for export")
        result = {"export_path": str(store.export(args.run_dir, compose, lock))}
    else:
        result = {name: store.latest(name, compose, lock) for name in REPOSITORIES}
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
