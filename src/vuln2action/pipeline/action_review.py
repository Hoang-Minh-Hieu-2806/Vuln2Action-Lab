"""Durable action-review history in existing run directories; never executes actions."""

from __future__ import annotations

import json
import os
import re
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

from vuln2action.domain import Workflow
from vuln2action.reproduction.action_adapter import ActionRequest, canonical_hash, propose_action

ID = re.compile(r"[0-9a-f]{32}\Z")
EXECUTION_STATUS = "EXECUTION_NOT_IMPLEMENTED"


def expected_request(run_id: str, workflow: Workflow) -> ActionRequest:
    """Deterministic first read-only probe bound to the current workflow."""
    return ActionRequest(
        run_id=run_id,
        workflow_sha256=canonical_hash(workflow.model_dump(mode="json")),
        step_id=workflow.steps[0].id,
        action_id="CHECK_TARGET_HEALTH",
        parameters={"target": "vulnerable"},
    )


DECISIONS = {"PENDING", "APPROVED", "REJECTED", "EXPIRED", "INVALIDATED"}


def _timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("REVIEW_INTEGRITY_FAILURE")
    return parsed


class ReviewStore:
    def __init__(self, run_dir: Path, reviewer: str = "local-owner"):
        if Path(run_dir).is_symlink():
            raise ValueError("Unsafe run directory")
        self.run_dir = Path(run_dir).resolve()
        self.root = self.run_dir / "action_reviews"
        self.reviewer = reviewer

    def _directory(self, proposal_id: str) -> Path:
        if not isinstance(proposal_id, str) or not ID.fullmatch(proposal_id):
            raise ValueError("Invalid proposal id")
        path = self.root / proposal_id
        if (
            self.root.is_symlink()
            or path.is_symlink()
            or not path.resolve().is_relative_to(self.run_dir)
        ):
            raise ValueError("Unsafe review storage path")
        return path

    @contextmanager
    def _lock(self, directory: Path):
        lock = directory / ".writing"
        lock.mkdir()  # Exclusive; a crash leaves a lock and requires explicit recovery.
        try:
            yield
        finally:
            lock.rmdir()

    def history(self, proposal_id: str, *, _locked: bool = False) -> list[dict]:
        directory = self._directory(proposal_id)
        if (directory / ".writing").exists() and not _locked or list(directory.glob("*.tmp")):
            raise ValueError("REVIEW_INTEGRITY_FAILURE")
        files = sorted(directory.glob("*.json"))
        if not files:
            raise ValueError("REVIEW_NOT_FOUND")
        records = []
        previous = None
        event_ids = set()
        for index, path in enumerate(files):
            if path.is_symlink() or path.name != f"{index:08d}.json":
                raise ValueError("REVIEW_INTEGRITY_FAILURE")
            record = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(record, dict):
                raise TypeError("REVIEW_INTEGRITY_FAILURE")
            digest = record.pop("integrity_sha256", None)
            if (
                canonical_hash(record) != digest
                or record.get("schema_version") != 1
                or record.get("previous_event_hash") != previous
                or record.get("proposal_id") != proposal_id
                or record.get("sequence") != index
                or record.get("run_id") != self.run_dir.name
                or record.get("decision") not in DECISIONS
                or not isinstance(record.get("event_id"), str)
                or not ID.fullmatch(record["event_id"])
                or record["event_id"] in event_ids
                or record.get("execution_status") != "EXECUTION_NOT_IMPLEMENTED"
            ):
                raise ValueError("REVIEW_INTEGRITY_FAILURE")
            action = ActionRequest.model_validate(record["request"])
            if (
                action.run_id != self.run_dir.name
                or record["request_hash"] != canonical_hash(action.model_dump(mode="json"))
                or record["parameters_hash"] != canonical_hash(action.parameters.model_dump())
                or not isinstance(record["reason"], str)
                or not record["reason"].strip()
                or (index == 0) != (record["decision"] == "PENDING")
            ):
                raise ValueError("REVIEW_INTEGRITY_FAILURE")
            created = _timestamp(record["created_at"])
            if created > datetime.now(UTC):
                raise ValueError("REVIEW_INTEGRITY_FAILURE")
            if index == 0:
                if record["reviewer"] is not None or record["expires_at"] is not None:
                    raise ValueError("REVIEW_INTEGRITY_FAILURE")
            else:
                first = records[0]
                if (
                    any(
                        record[key] != first[key]
                        for key in ("request", "request_hash", "parameters_hash")
                    )
                    or created < _timestamp(records[-1]["created_at"])
                    or not isinstance(record["reviewer"], str)
                    or not record["reviewer"].strip()
                    or _timestamp(record["expires_at"]) <= created
                    and record["decision"] != "EXPIRED"
                ):
                    raise ValueError("REVIEW_INTEGRITY_FAILURE")
            previous = digest
            event_ids.add(record["event_id"])
            records.append({**record, "integrity_sha256": digest})
        if not _locked and (
            (directory / ".writing").exists() or sorted(directory.glob("*.json")) != files
        ):
            raise ValueError("REVIEW_INTEGRITY_FAILURE")
        return records

    def _append(self, directory: Path, payload: dict) -> dict:
        history = (
            self.history(directory.name, _locked=True) if list(directory.glob("*.json")) else []
        )
        record = {
            "schema_version": 1,
            "event_id": uuid.uuid4().hex,
            "proposal_id": directory.name,
            "sequence": len(history),
            "previous_event_hash": history[-1]["integrity_sha256"] if history else None,
            "run_id": self.run_dir.name,
            "created_at": datetime.now(UTC).isoformat(),
            **payload,
            "execution_status": "EXECUTION_NOT_IMPLEMENTED",
        }
        record["integrity_sha256"] = canonical_hash(record)
        temporary = directory / (uuid.uuid4().hex + ".tmp")
        with temporary.open("x", encoding="utf-8") as handle:
            json.dump(record, handle, ensure_ascii=False, sort_keys=True, allow_nan=False)
            handle.flush()
            os.fsync(handle.fileno())
        # Atomic no-overwrite publication; an interrupted temp write cannot become an approval.
        os.link(temporary, directory / f"{len(history):08d}.json")
        temporary.unlink()
        return record

    def create(self, workflow: Workflow, request: ActionRequest) -> dict:
        if request.run_id != self.run_dir.name:
            raise ValueError("Run identity mismatch")
        proposal = propose_action(workflow, request)
        if proposal["status"] != "ACTION_PROPOSED":
            raise ValueError(proposal["status"])
        if self.root.is_symlink():
            raise ValueError("Unsafe review storage")
        self.root.mkdir(exist_ok=True)
        directory = self._directory(uuid.uuid4().hex)
        directory.mkdir(exist_ok=False)
        with self._lock(directory):
            return self._append(
                directory,
                {
                    "decision": "PENDING",
                    "request": request.model_dump(mode="json"),
                    "request_hash": proposal["request_sha256"],
                    "parameters_hash": canonical_hash(request.parameters.model_dump()),
                    "reviewer": None,
                    "reason": "Operator proposal; human decision required.",
                    "expires_at": None,
                },
            )

    def decide(
        self,
        proposal_id: str,
        *,
        reviewer: str,
        decision: str,
        reason: str,
        expected_event_hash: str,
        ttl_seconds: int = 3600,
    ) -> dict:
        if not isinstance(reviewer, str) or reviewer != self.reviewer or not reviewer.strip():
            raise ValueError("Invalid configured reviewer")
        if (
            decision not in {"APPROVED", "REJECTED", "INVALIDATED"}
            or not isinstance(reason, str)
            or not reason.strip()
        ):
            raise ValueError("Decision and reason are required")
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 86400:
            raise ValueError("Invalid expiry policy")
        directory = self._directory(proposal_id)
        with self._lock(directory):
            history = self.history(proposal_id, _locked=True)
            latest = history[-1]
            if latest["integrity_sha256"] != expected_event_hash:
                raise ValueError("Stale or duplicate review submission")
            if decision == "APPROVED" and (
                any(event["decision"] in {"EXPIRED", "INVALIDATED"} for event in history)
                or latest["decision"] == "APPROVED"
                and _timestamp(latest["expires_at"]) <= datetime.now(UTC)
            ):
                raise ValueError("Create a new proposal after expiry or invalidation")
            first = history[0]
            return self._append(
                directory,
                {
                    "decision": decision,
                    "request": first["request"],
                    "request_hash": first["request_hash"],
                    "parameters_hash": first["parameters_hash"],
                    "reviewer": reviewer,
                    "reason": reason,
                    "expires_at": (datetime.now(UTC) + timedelta(seconds=ttl_seconds)).isoformat(),
                },
            )

    def resolve(self, proposal_id: str) -> dict:
        """Reload current decision, recording expiry as an immutable event."""
        latest = self.history(proposal_id)[-1]
        if latest["decision"] == "APPROVED" and _timestamp(latest["expires_at"]) <= datetime.now(
            UTC
        ):
            with self._lock(self._directory(proposal_id)):
                latest = self.history(proposal_id, _locked=True)[-1]
                if latest["decision"] == "APPROVED" and _timestamp(
                    latest["expires_at"]
                ) <= datetime.now(UTC):
                    latest = self._append(
                        self._directory(proposal_id),
                        {
                            key: latest[key]
                            for key in (
                                "request",
                                "request_hash",
                                "parameters_hash",
                                "reviewer",
                                "expires_at",
                            )
                        }
                        | {"decision": "EXPIRED", "reason": "Approval TTL elapsed."},
                    )
        return latest

    def validate(self, proposal_id: str, current: ActionRequest) -> dict:
        status = "APPROVED"
        try:
            latest = self.resolve(proposal_id)
            records = self.history(proposal_id)
            latest = records[-1]
            stored = records[0]["request"]
            for key, reason in [
                ("workflow_sha256", "WORKFLOW_HASH_MISMATCH"),
                ("registry_version", "REGISTRY_VERSION_MISMATCH"),
            ]:
                if stored[key] != getattr(current, key):
                    status = reason
            if (
                stored["lab_id"] != current.lab_id
                or stored["parameters"]["target"] != current.parameters.target
            ):
                status = "TARGET_MISMATCH"
            elif records[0]["parameters_hash"] != canonical_hash(current.parameters.model_dump()):
                status = "PARAMETER_HASH_MISMATCH"
            elif status == "APPROVED" and records[0]["request_hash"] != canonical_hash(
                current.model_dump(mode="json")
            ):
                status = "REQUEST_HASH_MISMATCH"
            if status == "APPROVED":
                status = {
                    "PENDING": "REVIEW_PENDING",
                    "REJECTED": "REVIEW_REJECTED",
                    "INVALIDATED": "REVIEW_INVALIDATED",
                    "EXPIRED": "REVIEW_EXPIRED",
                    "APPROVED": "APPROVED",
                }[latest["decision"]]
                if status == "APPROVED":
                    if latest["reviewer"] != self.reviewer or not self.reviewer.strip():
                        status = "REVIEW_INVALIDATED"
                    elif _timestamp(latest["expires_at"]) <= datetime.now(UTC):
                        status = "REVIEW_EXPIRED"
            if (status.endswith("MISMATCH") or status == "REVIEW_INVALIDATED") and latest[
                "decision"
            ] == "APPROVED":
                self.decide(
                    proposal_id,
                    reviewer=self.reviewer,
                    decision="INVALIDATED",
                    reason=status,
                    expected_event_hash=latest["integrity_sha256"],
                )
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            status = (
                "REVIEW_NOT_FOUND" if str(exc) == "REVIEW_NOT_FOUND" else "REVIEW_INTEGRITY_FAILURE"
            )
        return {"status": status, "execution_status": "EXECUTION_NOT_IMPLEMENTED"}

    def export(self, proposal_id: str) -> dict:
        """Self-contained chain; hashes are checksums, not reviewer signatures."""
        events = self.history(proposal_id)
        evidence = {
            "schema_version": 1,
            "proposal_id": proposal_id,
            "events": events,
            "execution_status": "EXECUTION_NOT_IMPLEMENTED",
        }
        return {**evidence, "integrity_sha256": canonical_hash(evidence)}
