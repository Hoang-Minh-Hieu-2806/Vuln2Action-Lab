"""Static image identity checks; a syntactically valid digest is not provenance."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
PLATFORM = re.compile(r"[a-z0-9]+/[a-z0-9_]+(?:/[A-Za-z0-9]+)?\Z")
SERVICES = {"vulnerable": "2.4.49", "patched": "2.4.51", "verifier": "python-runtime"}
REPOSITORIES = {name: "vuln2action/apache-41773-" + name for name in SERVICES}
MANIFEST_TYPES = {
    "OCI_IMAGE_MANIFEST": "application/vnd.oci.image.manifest.v1+json",
    "OCI_IMAGE_INDEX": "application/vnd.oci.image.index.v1+json",
    "DOCKER_IMAGE_MANIFEST": "application/vnd.docker.distribution.manifest.v2+json",
    "DOCKER_MANIFEST_LIST": "application/vnd.docker.distribution.manifest.list.v2+json",
}


def validate_image_lock(compose: dict, lock: dict) -> dict[str, Any]:
    if not isinstance(compose, dict) or not isinstance(lock, dict):
        return {
            "status": "IMAGE_LOCK_INCOMPLETE",
            "diagnostics": ["Malformed image lock"],
            "inventory": [],
        }
    services = compose.get("services", {})
    entries = lock.get("images", {})
    errors = []
    inventory = []
    if not isinstance(services, dict) or not isinstance(entries, dict):
        return {
            "status": "IMAGE_LOCK_INCOMPLETE",
            "diagnostics": ["Malformed service inventory"],
            "inventory": [],
        }
    if lock.get("schema_version") != 1:
        errors.append("IMAGE_LOCK_INCOMPLETE: unsupported schema")
    if set(entries) != set(SERVICES) or set(services) != set(SERVICES):
        errors.append("UNEXPECTED_IMAGE: required service set differs")
    for name in sorted(set(services) | set(entries)):
        service = services.get(name, {})
        entry = entries.get(name, {})
        if not isinstance(service, dict) or not isinstance(entry, dict):
            errors.append(f"IMAGE_LOCK_INCOMPLETE: {name}")
            continue
        reference = service.get("image", "")
        digest = entry.get("digest", "")
        inventory.append({"service": name, "image": reference, **entry})
        if not isinstance(digest, str) or not DIGEST.fullmatch(digest) or len(set(digest[7:])) < 4:
            errors.append(f"IMAGE_DIGEST_UNVERIFIED: {name} missing, invalid or placeholder digest")
        if not entry.get("repository") or reference != f"{entry.get('repository')}@{digest}":
            errors.append(f"IMAGE_REFERENCE_MISMATCH: {name}")
        if entry.get("repository") != REPOSITORIES.get(name):
            errors.append(f"IMAGE_REPOSITORY_MISMATCH: {name}")
        if entry.get("expected_version") != SERVICES.get(name):
            errors.append(f"VERSION_UNVERIFIED: {name}")
        if name in {"vulnerable", "patched"} and entry.get("software_version") != SERVICES[name]:
            errors.append(f"IMAGE_SOFTWARE_VERSION_MISMATCH: {name}")
        try:
            verified_at = datetime.fromisoformat(entry.get("verified_at") or "")
            if verified_at.tzinfo is None:
                raise ValueError("Missing timezone")
        except (ValueError, TypeError):
            errors.append(f"IMAGE_VERIFICATION_DATE_UNVERIFIED: {name}")
        if (
            entry.get("verification_status") != "VERIFIED_DIGEST"
            or not entry.get("verification_source")
            or not entry.get("verified_at")
            or not entry.get("upstream_source")
            or not entry.get("architecture")
        ):
            errors.append(f"SOURCE_UNVERIFIED: {name}")
        architecture = entry.get("architecture")
        if (
            not isinstance(architecture, str)
            or not PLATFORM.fullmatch(architecture)
            or service.get("platform") != architecture
        ):
            errors.append(f"IMAGE_ARCHITECTURE_UNVERIFIED: {name}")
        kind = entry.get("digest_type")
        evidence = entry.get("registry_evidence")
        if (
            kind not in MANIFEST_TYPES
            or not isinstance(evidence, dict)
            or any(
                evidence.get(key) != entry.get(key)
                for key in (
                    "repository",
                    "digest",
                    "expected_version",
                    "software_version",
                    "architecture",
                    "digest_type",
                )
            )
            or evidence.get("media_type") != MANIFEST_TYPES.get(kind)
            or not str(evidence.get("source", "")).startswith("https://")
            or evidence.get("upstream_verified") is not True
        ):
            errors.append(f"IMAGE_REGISTRY_EVIDENCE_UNVERIFIED: {name}")
        if kind in {"OCI_IMAGE_INDEX", "DOCKER_MANIFEST_LIST"}:
            selected = entry.get("platform_manifest_digest")
            if (
                not isinstance(selected, str)
                or not DIGEST.fullmatch(selected)
                or not isinstance(evidence, dict)
                or not isinstance(evidence.get("platform_manifests"), dict)
                or evidence.get("platform_manifests", {}).get(architecture) != selected
            ):
                errors.append(f"IMAGE_PLATFORM_MANIFEST_UNVERIFIED: {name}")
        if name == "verifier" and not re.fullmatch(
            r"\d+\.\d+\.\d+", str(entry.get("software_version", ""))
        ):
            errors.append("VERSION_UNVERIFIED: verifier exact Python version is missing")
    return {
        "status": "IMAGE_LOCK_VALID" if not errors else "LAB_IMAGE_UNVERIFIED",
        "diagnostics": errors,
        "inventory": inventory,
        "limitations": [
            "Registry evidence is an owner-supplied declaration, not authenticated by this offline checker; source and binary correspondence need external verification. No daemon was queried."
        ],
    }
