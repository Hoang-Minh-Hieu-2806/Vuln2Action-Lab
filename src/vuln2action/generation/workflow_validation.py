"""Structural-only validation for model-generated workflows."""

from __future__ import annotations

import re
from typing import Any

from vuln2action.domain import Workflow
from vuln2action.generation.t5 import PHASES

_PHASE = re.compile(r"^(Explore|Experiment|Exploit) step$", re.IGNORECASE)
_COMMAND_LIKE = re.compile(r"(?:\b(?:sudo|bash|powershell|curl|wget|nc)\b|&&|\|\|)", re.IGNORECASE)


def validate_workflow(workflow: Workflow) -> dict[str, Any]:
    """Report schema/phase diagnostics; this does not judge correctness or safety."""
    if not workflow.steps or not workflow.raw_generation:
        return {
            "status": "INVALID",
            "errors": ["Workflow steps or raw model output are empty."],
            "warnings": [],
            "present_phases": [],
            "missing_phases": list(PHASES),
            "semantic_correctness": "NOT_EVALUATED",
        }

    present: list[str] = []
    warnings: list[str] = []
    seen_ids: set[str] = set()
    for step in workflow.steps:
        if step.id in seen_ids:
            warnings.append(f"Duplicate step id: {step.id}")
        seen_ids.add(step.id)
        match = _PHASE.match(step.action)
        if match and match.group(1).title() not in present:
            present.append(match.group(1).title())
        if _COMMAND_LIKE.search(step.detail):
            warnings.append(f"Command-like content requires human review in {step.id}.")

    missing = [phase for phase in PHASES if phase not in present]
    has_review_step = any(step.id == "review" for step in workflow.steps)
    if has_review_step:
        warnings.append("Output did not parse into recognized phase markers.")
    if missing:
        status = "INCOMPLETE"
    elif warnings:
        status = "REQUIRES_HUMAN_REVIEW"
    else:
        status = "STRUCTURALLY_VALID"
    return {
        "status": status,
        "errors": [],
        "warnings": warnings,
        "present_phases": present,
        "missing_phases": missing,
        "semantic_correctness": "NOT_EVALUATED",
        "cve_relevance": "NOT_EVALUATED",
        "lab_execution": "NOT_RUN",
    }
