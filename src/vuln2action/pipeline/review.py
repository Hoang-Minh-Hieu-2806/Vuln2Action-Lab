"""Append-only human review and feedback records for E2E runs.

Records are evidence references only. They never alter the original mapping,
workflow, or lab result and are not automatically exported as training data.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

RUN_ID = re.compile(r"\d{8}T\d{6}-[0-9a-f]{12}\Z")
EDB_ID = re.compile(r"EDB-\d+\Z", re.IGNORECASE)
REVIEW_DECISIONS = {"ACCEPT", "REJECT", "REQUEST_MORE_EVIDENCE"}
FEEDBACK_LABELS = {"HUMAN_REVIEWED", "HUMAN_CORRECTED", "REJECTED"}


def _write_new_json(directory: Path, payload: dict[str, Any]) -> Path:
    parent = directory.parent.resolve()
    if directory.is_symlink():
        raise ValueError("review event directory must not be a symlink")
    directory.mkdir(parents=True, exist_ok=True)
    if not directory.resolve().is_relative_to(parent):
        raise ValueError("review event directory escaped the run directory")
    event_id = uuid.uuid4().hex
    body = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
    digest = hashlib.sha256(body).hexdigest()
    event_path = directory / f"{event_id}.json"
    # Exclusive creation avoids overwriting prior review or feedback evidence.
    with event_path.open("xb") as handle:
        handle.write(body)
        handle.flush()
        os.fsync(handle.fileno())
    manifest = {
        "event_id": event_id,
        "file": event_path.name,
        "sha256": digest,
        "size_bytes": len(body),
    }
    with (directory / f"{event_id}.manifest.json").open("xb") as handle:
        handle.write(json.dumps(manifest, indent=2).encode("utf-8") + b"\n")
        handle.flush()
        os.fsync(handle.fileno())
    return event_path


def _candidate_ids(mapping: dict[str, Any]) -> set[str]:
    found: set[str] = set()

    def visit(value: Any) -> None:
        if isinstance(value, dict):
            edb_id = value.get("edb_id") or value.get("exploit_id")
            if isinstance(edb_id, str) and EDB_ID.fullmatch(edb_id):
                found.add(edb_id.upper())
            for child in value.values():
                visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)

    visit(mapping)
    return found


def record_mapping_review(
    run_dir: str | Path,
    run_metadata: dict[str, Any],
    mapping: dict[str, Any],
    *,
    edb_id: str,
    decision: str,
    reviewer: str,
    rationale: str,
) -> dict[str, Any]:
    """Record a human decision for a candidate already present in run evidence."""
    normalized_id = edb_id.strip().upper()
    normalized_decision = decision.strip().upper()
    if normalized_decision not in REVIEW_DECISIONS:
        raise ValueError("decision must be ACCEPT, REJECT, or REQUEST_MORE_EVIDENCE")
    if not EDB_ID.fullmatch(normalized_id) or normalized_id not in _candidate_ids(mapping):
        raise ValueError("EDB identifier is not a candidate in this run's mapping evidence")
    if not reviewer.strip() or not rationale.strip():
        raise ValueError("reviewer and rationale are required")
    run_id = str(run_metadata.get("run_id", ""))
    if not RUN_ID.fullmatch(run_id):
        raise ValueError("invalid run id")
    payload = {
        "schema_version": 1,
        "run_id": run_id,
        "cve_id": run_metadata.get("cve_id"),
        "created_at": datetime.now(UTC).isoformat(),
        "producer": "human_mapping_review",
        "edb_id": normalized_id,
        "decision": normalized_decision,
        "reviewer": reviewer.strip(),
        "rationale": rationale.strip(),
        "mapping_snapshot_sha256": hashlib.sha256(
            json.dumps(mapping, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode(
                "utf-8"
            )
        ).hexdigest(),
        "verification_status": "MANUALLY_REVIEWED"
        if normalized_decision == "ACCEPT"
        else normalized_decision,
        "lab_verified": False,
    }
    path = _write_new_json(Path(run_dir) / "mapping_reviews", payload)
    return {
        **payload,
        "evidence_path": str(path),
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }


def record_feedback(
    run_dir: str | Path,
    run_metadata: dict[str, Any],
    *,
    status: str,
    reviewer: str,
    rationale: str,
    corrected_workflow: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Save one feedback record without mutating run evidence or training data."""
    normalized_status = status.strip().upper()
    if normalized_status not in FEEDBACK_LABELS:
        raise ValueError("status must be HUMAN_REVIEWED, HUMAN_CORRECTED, or REJECTED")
    if normalized_status == "HUMAN_CORRECTED" and not isinstance(corrected_workflow, dict):
        raise ValueError("HUMAN_CORRECTED feedback requires a corrected workflow object")
    if normalized_status != "HUMAN_CORRECTED" and corrected_workflow is not None:
        raise ValueError("corrected_workflow is only valid for HUMAN_CORRECTED feedback")
    if not reviewer.strip() or not rationale.strip():
        raise ValueError("reviewer and rationale are required")
    run_id = str(run_metadata.get("run_id", ""))
    if not RUN_ID.fullmatch(run_id):
        raise ValueError("invalid run id")
    payload = {
        "schema_version": 1,
        "run_id": run_id,
        "cve_id": run_metadata.get("cve_id"),
        "created_at": datetime.now(UTC).isoformat(),
        "producer": "human_feedback",
        "status": normalized_status,
        "reviewer": reviewer.strip(),
        "rationale": rationale.strip(),
        "workflow_source": run_metadata.get("workflow_source", "NOT_GENERATED"),
        "reproduction_verdict": run_metadata.get("reproduction_verdict", "NOT_RUN"),
        "lab_execution": run_metadata.get("lab_execution", "NOT_RUN"),
        "corrected_workflow": corrected_workflow,
        "corrected_workflow_source": "HUMAN_AUTHORED" if corrected_workflow is not None else None,
        "training_export_status": "NOT_EXPORTED",
    }
    path = _write_new_json(Path(run_dir) / "feedback", payload)
    return {
        **payload,
        "evidence_path": str(path),
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }


def export_feedback_records(run_root: str | Path) -> list[dict[str, Any]]:
    """Read feedback records deterministically; performs no training/export write."""
    root = Path(run_root).resolve()
    records: list[dict[str, Any]] = []
    for path in sorted(root.glob("*/feedback/*.json")):
        if path.name.endswith(".manifest.json"):
            continue
        if path.is_symlink() or not path.resolve().is_relative_to(root):
            raise ValueError("feedback path escaped run root")
        manifest_path = path.with_name(path.stem + ".manifest.json")
        if manifest_path.is_symlink() or not manifest_path.resolve().is_relative_to(root):
            raise ValueError("feedback manifest path escaped run root")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != manifest.get("sha256"):
            raise ValueError(f"feedback integrity mismatch: {path.name}")
        records.append(json.loads(raw))
    return records


def list_review_events(run_dir: str | Path, event_type: str) -> list[dict[str, Any]]:
    """Read and verify immutable mapping-review or feedback event files."""
    if event_type not in {"mapping_reviews", "feedback"}:
        raise ValueError("unsupported review event type")
    directory = Path(run_dir).resolve() / event_type
    if not directory.exists():
        return []
    if directory.is_symlink():
        raise ValueError("review event directory must not be a symlink")
    records = []
    for path in sorted(directory.glob("*.json")):
        if path.name.endswith(".manifest.json"):
            continue
        manifest_path = path.with_name(path.stem + ".manifest.json")
        if (
            path.is_symlink()
            or manifest_path.is_symlink()
            or not path.resolve().is_relative_to(directory.resolve())
            or not manifest_path.resolve().is_relative_to(directory.resolve())
        ):
            raise ValueError("review event path escaped its run directory")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != manifest.get("sha256"):
            raise ValueError(f"review event integrity mismatch: {path.name}")
        records.append(json.loads(raw))
    return records
