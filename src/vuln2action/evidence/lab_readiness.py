"""Exclusive immutable readiness bundles; no runtime operation is available."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path

from vuln2action.reproduction.action_adapter import REGISTRY, REGISTRY_VERSION


def write_readiness_bundle(run_dir: Path, preflight: dict) -> dict:
    directory = run_dir / "lab_readiness"
    directory.mkdir(exist_ok=False)
    timestamp = datetime.now(UTC).isoformat()
    artifacts = {
        "lab_preflight.json": preflight,
        "image_inventory.json": preflight.get("image_lock", {}).get("inventory", []),
        "image_lock_validation.json": preflight.get("image_lock", {}),
        "compose_security_audit.json": preflight.get("checks", {}),
        "action_registry.json": {"version": REGISTRY_VERSION, "actions": REGISTRY},
        "adapter_policy.json": {
            "status": "ACTION_REVIEW_REQUIRED",
            "execution": "EXECUTION_NOT_IMPLEMENTED",
            "text_to_command": False,
        },
    }
    manifest = {
        "run_id": run_dir.name,
        "producer": "lab_readiness_v1",
        "timestamp": timestamp,
        "files": {},
    }
    for name, value in artifacts.items():
        raw = json.dumps(value, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
        temporary = directory / (name + ".tmp")
        with temporary.open("xb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.rename(directory / name)
        manifest["files"][name] = {
            "sha256": hashlib.sha256(raw).hexdigest(),
            "size_bytes": len(raw),
        }
    with (directory / "evidence_manifest.json").open("x", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2)
    return manifest


def verify_readiness_bundle(directory: Path) -> dict:
    manifest = json.loads((directory / "evidence_manifest.json").read_text(encoding="utf-8"))
    expected = {
        "lab_preflight.json",
        "image_inventory.json",
        "image_lock_validation.json",
        "compose_security_audit.json",
        "action_registry.json",
        "adapter_policy.json",
    }
    if (
        set(manifest.get("files", {})) != expected
        or manifest.get("run_id") != directory.parent.name
    ):
        raise ValueError("Invalid readiness artifact identifiers or run identity")
    for name, record in manifest["files"].items():
        path = directory / name
        if path.is_symlink() or not path.resolve().is_relative_to(directory.resolve()):
            raise ValueError("Unsafe readiness evidence path")
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != record["sha256"] or len(raw) != record["size_bytes"]:
            raise ValueError("Readiness evidence hash mismatch")
    return manifest
