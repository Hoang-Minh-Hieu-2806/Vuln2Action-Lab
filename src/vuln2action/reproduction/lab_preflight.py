"""Read-only static preflight for a local lab definition; never invokes Docker."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path, PureWindowsPath
from typing import Any

from vuln2action.config import load_yaml
from vuln2action.connectors.labs import load_lab_manifest
from vuln2action.reproduction.action_adapter import REGISTRY_VERSION
from vuln2action.reproduction.image_lock import validate_image_lock
from vuln2action.reproduction.image_provenance import inspect_build_provenance
from vuln2action.reproduction.owner_evidence import REQUIRED_LEVEL, OwnerEvidenceStore
from vuln2action.utils.filesystem import repo_path


def inspect_lab_preflight(lab_id: str, labs_root: str | Path | None = None) -> dict[str, Any]:
    """Check static isolation and digest prerequisites without starting services."""
    root = Path(labs_root) if labs_root is not None else repo_path("labs")
    manifest = load_lab_manifest(lab_id, root)
    lab_dir = root / lab_id
    compose_path = lab_dir / manifest.compose_file
    if not compose_path.is_file() or compose_path.is_symlink():
        return {
            "status": "LAB_PREFLIGHT_BLOCKED",
            "lab_id": lab_id,
            "checks": {"compose_present": False},
            "blockers": ["Compose configuration is missing or is a symlink."],
            "docker_invoked": False,
        }
    compose = load_yaml(compose_path)
    services = compose.get("services") if isinstance(compose, dict) else None
    networks = compose.get("networks") if isinstance(compose, dict) else None
    blockers: list[str] = []
    checks: dict[str, Any] = {"compose_present": True}
    if not isinstance(services, dict) or not services:
        blockers.append("Compose services are missing.")
        services = {}
    if not isinstance(networks, dict) or not networks:
        blockers.append("Compose network definitions are missing.")
        networks = {}
    internal_networks = {
        name
        for name, config in networks.items()
        if isinstance(config, dict)
        and config.get("internal") is True
        and not config.get("external")
        and config.get("driver", "bridge") == "bridge"
    }
    checks["internal_networks"] = sorted(internal_networks)
    if not internal_networks:
        blockers.append("No internal-only network is declared.")
    service_checks: dict[str, dict[str, Any]] = {}
    digest_inputs: set[str] = set()
    for service_name, service in services.items():
        if not isinstance(service, dict):
            blockers.append(f"Service {service_name} configuration is malformed.")
            continue
        networks_used = service.get("networks", [])
        if isinstance(networks_used, dict):
            networks_used = list(networks_used)
        if not isinstance(networks_used, list) or not networks_used:
            blockers.append(f"Service {service_name} has no explicit isolated network.")
            networks_used = []
        external_networks = sorted(set(networks_used) - internal_networks)
        if external_networks:
            blockers.append(
                f"Service {service_name} joins non-internal networks: {external_networks}."
            )
        if service.get("ports") or service.get("network_mode") == "host":
            blockers.append(f"Service {service_name} publishes ports or uses host networking.")
        if service.get("privileged") is True:
            blockers.append(f"Service {service_name} is privileged.")
        if service.get("network_mode") or service.get("cap_add"):
            blockers.append(
                f"Service {service_name} has network-mode override or extra capabilities."
            )
        if service.get("read_only") is not True or "ALL" not in service.get("cap_drop", []):
            blockers.append(f"Service {service_name} lacks read-only root or ALL capability drop.")
        if str(service.get("user", "")).split(":")[0] in {"", "0", "root"}:
            blockers.append(f"Service {service_name} does not declare a non-root user.")
        if "no-new-privileges:true" not in service.get("security_opt", []):
            blockers.append(f"Service {service_name} lacks no-new-privileges.")
        if service.get("restart", "no") != "no":
            blockers.append(f"Service {service_name} has an automatic restart policy.")
        mounts = service.get("volumes", [])
        if not isinstance(mounts, list):
            blockers.append(f"Service {service_name} has malformed volume configuration.")
            mounts = []
        host_mounts = []
        for mount in mounts:
            if isinstance(mount, dict):
                if mount.get("type") == "bind":
                    host_mounts.append(str(mount.get("source", "bind mount")))
                continue
            if not isinstance(mount, str):
                continue
            source = mount.split(":", 1)[0]
            if (
                source.startswith(("/", "\\\\", "./", "../", "~/"))
                or PureWindowsPath(source).is_absolute()
                or PureWindowsPath(mount).is_absolute()
                or re.match(r"^[A-Za-z]:[\\\\/]", mount)
            ):
                host_mounts.append(mount)
        if host_mounts:
            blockers.append(f"Service {service_name} declares host-path mounts.")
        resource_limits = {key: service.get(key) for key in ("mem_limit", "cpus", "pids_limit")}
        missing_limits = [key for key, value in resource_limits.items() if value in (None, "")]
        if missing_limits:
            blockers.append(f"Service {service_name} lacks resource limits: {missing_limits}.")
        service_checks[service_name] = {
            "networks": networks_used,
            "external_networks": external_networks,
            "ports_published": bool(service.get("ports")),
            "host_network": service.get("network_mode") == "host",
            "privileged": service.get("privileged") is True,
            "read_only": service.get("read_only") is True,
            "non_root_user_declared": bool(service.get("user")),
            "cap_drop_all": "ALL" in (service.get("cap_drop") or []),
            "resource_limits": resource_limits,
            "healthcheck_declared": isinstance(service.get("healthcheck"), dict),
        }
        build = service.get("build")
        args = build.get("args", {}) if isinstance(build, dict) else {}
        if isinstance(args, dict):
            for value in args.values():
                if isinstance(value, str) and "V2A_" in value and "BASE_IMAGE" in value:
                    digest_inputs.add(value)
        image = service.get("image")
        if isinstance(image, str) and "@sha256:" not in image:
            # Locally generated run tags are not immutable provenance.
            blockers.append(f"Service {service_name} image reference is not digest-pinned.")
    checks["services"] = service_checks
    checks["digest_inputs"] = sorted(digest_inputs)
    checks["all_images_digest_pinned"] = not any(
        isinstance(service, dict)
        and isinstance(service.get("image"), str)
        and "@sha256:" not in service["image"]
        for service in services.values()
    )
    checks["docker_invoked"] = False
    checks["runtime_verified"] = False
    status = (
        "LAB_PREFLIGHT_PASSED"
        if not blockers
        else (
            "LAB_IMAGE_UNVERIFIED"
            if all("image reference is not digest-pinned" in item for item in blockers)
            else "LAB_PREFLIGHT_BLOCKED"
        )
    )
    lock_path = lab_dir / "image-lock.json"
    lock = {}
    try:
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
        image_lock = validate_image_lock(compose, lock)
    except (OSError, ValueError, TypeError):
        image_lock = {
            "status": "IMAGE_LOCK_INCOMPLETE",
            "diagnostics": ["Image lock missing or malformed."],
            "inventory": [],
        }
    build_provenance = inspect_build_provenance(lab_dir, compose, lock)
    owner_evidence = {}
    try:
        evidence_store = OwnerEvidenceStore(lab_dir)
        owner_evidence = {
            name: evidence_store.latest(name, compose, lock)
            for name in ("vulnerable", "patched", "verifier")
        }
    except (OSError, ValueError, TypeError, KeyError):
        owner_evidence = {
            name: {
                "service": name,
                "level": "OWNER_ASSERTED",
                "required_level": REQUIRED_LEVEL,
                "missing": ["EVIDENCE_INTEGRITY_FAILURE"],
                "execution_status": "EXECUTION_NOT_IMPLEMENTED",
            }
            for name in ("vulnerable", "patched", "verifier")
        }
    if image_lock["status"] == "IMAGE_LOCK_VALID" and any(
        item.get("provenance_status") != "BUILD_PROVENANCE_DECLARATION_COMPLETE"
        for item in build_provenance["services"].values()
    ):
        image_lock["status"] = "LAB_IMAGE_UNVERIFIED"
        image_lock["diagnostics"].append("BUILD_PROVENANCE_BLOCKED")
    if any(item["level"] != REQUIRED_LEVEL for item in owner_evidence.values()):
        image_lock["status"] = "LAB_IMAGE_UNVERIFIED"
        image_lock["diagnostics"].append("OWNER_EVIDENCE_VERIFICATION_INCOMPLETE")
    if image_lock["status"] != "IMAGE_LOCK_VALID":
        status = (
            "LAB_IMAGE_UNVERIFIED"
            if status in {"LAB_PREFLIGHT_PASSED", "LAB_IMAGE_UNVERIFIED"}
            else status
        )
    return {
        "timestamp": datetime.now(UTC).isoformat(),
        "configuration_sha256": hashlib.sha256(compose_path.read_bytes()).hexdigest(),
        "image_lock_sha256": hashlib.sha256(lock_path.read_bytes()).hexdigest()
        if lock_path.is_file()
        else None,
        "image_lock": image_lock,
        "build_provenance": build_provenance,
        "owner_evidence": owner_evidence,
        "adapter_registry_version": REGISTRY_VERSION,
        "adapter_status": "ACTION_REVIEW_REQUIRED",
        "runtime_status": "NOT_RUN",
        "warnings": ["Target startup and health checks require separate runtime approval."],
        "status": status if status != "LAB_PREFLIGHT_PASSED" else "LAB_ADAPTER_NOT_READY",
        "lab_id": lab_id,
        "vulnerability_id": manifest.vulnerability_id,
        "checks": checks,
        "blockers": blockers,
        "limitations": [
            "Static configuration review only; Docker daemon and runtime state were not queried.",
            "Digest placeholders are not proof that an owner supplied the expected immutable image identities.",
        ],
    }
