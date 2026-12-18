"""Non-executing fixed action proposals with exact, expiring review bindings."""

from __future__ import annotations

import hashlib
import json
import math
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from vuln2action.domain import Workflow
from vuln2action.generation.workflow_validation import validate_workflow

REGISTRY_VERSION = "apache-metadata-v1"
LAB_ID = "cve-2021-41773-apache"
REGISTRY = {
    key: {
        "version": 1,
        "description": description,
        "timeout_seconds": 3,
        "max_response_bytes": 4096,
        "approval_required": True,
        "safety": "READ_ONLY_METADATA",
        "evidence_requirements": ["target_identity", "timestamp", "observation"],
        "expected_output": {"target": "string", "observation": "object"},
    }
    for key, description in {
        "CHECK_TARGET_HEALTH": "Request fixed internal target health metadata",
        "READ_TARGET_METADATA": "Read fixed target identity metadata",
        "CHECK_SERVICE_VERSION": "Read fixed Apache binary version metadata",
    }.items()
}


def canonical_hash(value: object) -> str:
    """Sorted compact UTF-8 JSON, explicit nulls, finite normalized numbers.

    Integral floats (including negative zero) encode as integers. Other finite
    floats use Python's shortest round-trip JSON representation. Request schema
    v1 contains strings only; display fields are never part of ActionRequest.
    """

    def normalize(item: object) -> object:
        if isinstance(item, float):
            if not math.isfinite(item):
                raise ValueError("Non-finite canonical number")
            return int(item) if item.is_integer() else item
        if isinstance(item, dict):
            if not all(isinstance(key, str) for key in item):
                raise ValueError("Canonical object keys must be strings")
            return {key: normalize(child) for key, child in item.items()}
        if isinstance(item, list):
            return [normalize(child) for child in item]
        return item

    return hashlib.sha256(
        json.dumps(
            normalize(value),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()


class ActionParameters(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    target: Literal["vulnerable", "patched"]


class ActionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    run_id: str = Field(pattern=r"^\d{8}T\d{6}-[0-9a-f]{12}$")
    workflow_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    step_id: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9_-]+$")
    action_id: Literal["CHECK_TARGET_HEALTH", "READ_TARGET_METADATA", "CHECK_SERVICE_VERSION"]
    parameters: ActionParameters
    lab_id: Literal["cve-2021-41773-apache"] = LAB_ID
    registry_version: Literal["apache-metadata-v1"] = REGISTRY_VERSION


class ActionApproval(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    request_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    reviewer: str = Field(min_length=1, max_length=100)
    decision: Literal["APPROVED", "REJECTED"]
    reviewed_at: datetime
    expires_at: datetime


def propose_action(workflow: Workflow, request: ActionRequest) -> dict:
    reason = "ACTION_PROPOSED"
    if (
        workflow.lab_id != LAB_ID
        or workflow.cve_id != "CVE-2021-41773"
        or request.workflow_sha256 != canonical_hash(workflow.model_dump(mode="json"))
    ):
        reason = "ACTION_REJECTED"
    elif validate_workflow(workflow)["status"] != "STRUCTURALLY_VALID":
        reason = "WORKFLOW_INCOMPLETE"
    elif workflow.generation_metadata.get("workflow_source") != "MODEL_GENERATED":
        reason = "MANUAL_REVIEW_REQUIRED"
    elif request.step_id not in {step.id for step in workflow.steps}:
        reason = "UNSUPPORTED_WORKFLOW_STEP"
    return {
        "status": reason,
        "approval_state": "PENDING_REVIEW",
        "request": request.model_dump(mode="json"),
        "request_sha256": canonical_hash(request.model_dump(mode="json")),
        "registry_version": REGISTRY_VERSION,
        "timestamp": datetime.now(UTC).isoformat(),
        "execution": "EXECUTION_NOT_IMPLEMENTED",
    }


def check_approval(request: ActionRequest, approval: ActionApproval | None) -> str:
    if approval is None:
        return "PENDING_REVIEW"
    now = datetime.now(UTC)
    if approval.reviewed_at.tzinfo is None or approval.expires_at.tzinfo is None:
        return "APPROVAL_INVALIDATED"
    if (
        approval.request_sha256 != canonical_hash(request.model_dump(mode="json"))
        or approval.reviewed_at > now
    ):
        return "APPROVAL_INVALIDATED"
    if approval.expires_at <= now or approval.expires_at <= approval.reviewed_at:
        return "APPROVAL_EXPIRED"
    return approval.decision
