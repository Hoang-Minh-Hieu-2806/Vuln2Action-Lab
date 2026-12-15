"""Public response schemas for the read-only API."""

from __future__ import annotations

from vuln2action.pipeline.analyze import AnalysisOutcome
from vuln2action.pipeline.run import PipelineResult

AnalysisResponse = AnalysisOutcome
ReproductionResponse = PipelineResult

__all__ = ["AnalysisResponse", "ReproductionResponse"]
