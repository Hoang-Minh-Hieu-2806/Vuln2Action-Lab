"""Read-only vulnerability analysis route."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request

from api.schemas.result import AnalysisResponse
from vuln2action.domain import CveRecord
from vuln2action.exploitdb import build_exploitdb_view
from vuln2action.pipeline import analyze_cve

router = APIRouter(prefix="/analysis", tags=["analysis"])


@router.get("/resolve/{cve_id}")
def analyze_resolved_cve(cve_id: str, http_request: Request) -> dict[str, object]:
    """Resolve a CVE first, then run the configured analysis provider."""
    resolution = http_request.app.state.cve_resolver.resolve(cve_id)
    if resolution.cve is None:
        status_code = {
            "INVALID_CVE_ID": 422,
            "NOT_IN_LOCAL_DATASET": 404,
            "CVE_NOT_FOUND": 404,
            "SOURCE_UNAVAILABLE": 503,
        }.get(resolution.status, 400)
        raise HTTPException(status_code=status_code, detail=resolution.model_dump())

    settings = http_request.app.state.settings
    outcome = analyze_cve(
        resolution.cve,
        provider=settings.pipeline.default_provider,
        top_k=settings.pipeline.retrieval_top_k,
        backend=settings.retrieval.default_backend,
        capec_method=(
            http_request.app.state.capec_ranking_method
            if http_request.app.state.capec_service is not None
            else ""
        ),
        capec_service=http_request.app.state.capec_service,
    )
    workflow_kind = {
        "rule_based": "RULE_BASED",
        "t5": "T5_GENERATED",
        "simulated": "SIMULATED",
    }.get(outcome.provider, "MODEL_GENERATED")
    workflow = {
        "kind": workflow_kind,
        "provider": outcome.provider,
        "validation_status": "NOT_VALIDATED",
        "record": outcome.workflow.model_dump(mode="json"),
    }
    if not resolution.cve.lab_id:
        # The baseline rule provider invents a default demo lab id when the
        # record has none. Do not present that unrelated lab as CVE-specific.
        workflow = {
            "kind": "GENERATION_UNAVAILABLE",
            "provider": "unavailable",
            "validation_status": "NOT_VALIDATED",
            "record": None,
            "reason": "No lab is explicitly associated with this CVE record; generic rule output is withheld.",
        }
    selected_capec_id = outcome.capec.capec_id if outcome.capec else ""
    technique_texts = http_request.app.state.exploitdb_capec_techniques.get(selected_capec_id, [])
    exploitdb_view = build_exploitdb_view(
        cve_id=resolution.cve.cve_id,
        technique_texts=technique_texts,
        direct=http_request.app.state.exploitdb_direct_mapper,
        semantic_index=http_request.app.state.exploitdb_semantic_index,
        semantic_config=http_request.app.state.exploitdb_semantic_config,
        semantic_status=http_request.app.state.exploitdb_semantic_status,
        technique_source=(
            f"{selected_capec_id} execution_flow techniques"
            if selected_capec_id and technique_texts
            else "CAPEC execution_flow step techniques"
        ),
    )
    capec_mapping = {
        "status": "AVAILABLE" if outcome.capec else "MAPPING_UNAVAILABLE",
        "kind": "indirect_cwe_to_capec_prediction" if outcome.capec else "unavailable",
        "method": outcome.capec.method if outcome.capec else "unavailable",
        "source": outcome.capec.source if outcome.capec else outcome.capec_note,
        "selected_capec_id": outcome.capec.capec_id if outcome.capec else None,
        "score": outcome.capec.score if outcome.capec else None,
        "candidates": outcome.capec.candidates if outcome.capec else [],
    }
    if outcome.capec_selection is not None:
        capec_mapping["shared_selection"] = outcome.capec_selection
    elif http_request.app.state.capec_service_error:
        capec_mapping["status"] = "SOURCE_UNAVAILABLE"
        capec_mapping["source_error"] = "CAPEC relationship source unavailable"
    return {
        "resolution": resolution.model_dump(),
        "cwe_mapping": {
            "status": "AVAILABLE" if resolution.cve.cwe else "MAPPING_UNAVAILABLE",
            "method": "source-assigned CWE" if resolution.cve.cwe else "unavailable",
            "source": resolution.cwe_source,
            "cwe_ids": resolution.cve.cwe,
        },
        "capec_mapping": capec_mapping,
        "capec_selection": outcome.capec_selection
        or {
            "status": "SOURCE_UNAVAILABLE"
            if http_request.app.state.capec_service_error
            else "MAPPING_UNAVAILABLE",
            "message": "Canonical CAPEC XML relationship source is unavailable.",
            "ranking_method": http_request.app.state.capec_ranking_method,
            "candidate_count": 0,
            "results": [],
            "source_provenance": {},
            "warnings": [],
            "limitations": ["No mapping is reported without the canonical CAPEC XML source."],
        },
        "workflow": workflow,
        "exploitdb": exploitdb_view,
        "contexts": [item.model_dump(mode="json") for item in outcome.contexts],
    }


@router.post("", response_model=AnalysisResponse)
def analyze(request: CveRecord, http_request: Request) -> AnalysisResponse:
    settings = http_request.app.state.settings
    outcome = analyze_cve(
        request,
        provider=settings.pipeline.default_provider,
        top_k=settings.pipeline.retrieval_top_k,
        backend=settings.retrieval.default_backend,
        capec_method=(
            http_request.app.state.capec_ranking_method
            if http_request.app.state.capec_service is not None
            else ""
        ),
        capec_service=http_request.app.state.capec_service,
    )
    if http_request.app.state.capec_service_error:
        outcome.capec_selection = {
            "status": "SOURCE_UNAVAILABLE",
            "message": "Canonical CAPEC XML relationship source is unavailable.",
            "ranking_method": http_request.app.state.capec_ranking_method,
            "candidate_count": 0,
            "results": [],
            "source_provenance": {},
            "warnings": [],
            "limitations": ["No mapping is reported without the canonical CAPEC XML source."],
        }
    return outcome
