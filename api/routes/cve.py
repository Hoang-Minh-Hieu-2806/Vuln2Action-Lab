"""Read-only sample CVE routes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request

from vuln2action.connectors import get_sample_cve, load_sample_cves

router = APIRouter(prefix="/cve", tags=["cve"])


@router.get("/resolve/{cve_id}")
def resolve_cve(cve_id: str, request: Request) -> dict[str, object]:
    """Resolve a CVE from local records and return its source provenance."""
    result = request.app.state.cve_resolver.resolve(cve_id)
    status_code = {
        "INVALID_CVE_ID": 422,
        "NOT_IN_LOCAL_DATASET": 404,
        "CVE_NOT_FOUND": 404,
        "SOURCE_UNAVAILABLE": 503,
    }.get(result.status)
    if status_code:
        raise HTTPException(status_code=status_code, detail=result.model_dump())
    return {"resolution": result.model_dump()}


@router.get("")
def list_cves() -> list[dict[str, object]]:
    return [record.model_dump(mode="json") for record in load_sample_cves()]


@router.get("/{cve_id}")
def read_cve(cve_id: str) -> dict[str, object]:
    try:
        return get_sample_cve(cve_id).model_dump(mode="json")
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
