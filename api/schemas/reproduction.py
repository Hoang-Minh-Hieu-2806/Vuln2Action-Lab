"""Schemas used by the simulation-only reproduction endpoint."""

from __future__ import annotations

from vuln2action.domain import CveRecord
from vuln2action.pipeline.run import PipelineResult

ReproductionRequest = CveRecord
ReproductionResponse = PipelineResult

__all__ = ["ReproductionRequest", "ReproductionResponse"]
