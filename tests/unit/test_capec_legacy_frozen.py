"""Compare shared rankers to outputs frozen from HEAD before migration."""

import json
from pathlib import Path

import pytest

from vuln2action.domain import CapecRecord
from vuln2action.mapping.shared_capec import (
    RANKING_METHODS,
    CapecRelationship,
    RelationshipCatalog,
    SharedCapecService,
)

REFERENCE = json.loads(
    (Path(__file__).parents[1] / "fixtures/capec_c41_legacy.json").read_text(encoding="utf-8")
)


@pytest.fixture(scope="module")
def service():
    records = {cid: CapecRecord.model_validate(r) for cid, r in REFERENCE["records"].items()}
    edges = tuple(
        CapecRelationship(cwe, cid) for cid, r in records.items() for cwe in r.related_cwe_ids
    )
    catalog = RelationshipCatalog(
        edges,
        records,
        {},
        frozenset({"CWE-89", "CWE-20"}),
        "frozen fixture",
        "",
        "",
        "",
        "fixture",
        "",
        True,
    )
    return SharedCapecService(catalog)


@pytest.mark.parametrize("case", REFERENCE["cases"], ids=lambda c: str((c["query"], c["cwes"])))
@pytest.mark.parametrize("method", RANKING_METHODS)
def test_frozen_legacy_score_and_order_contract(service, case, method):
    result = service.select_for_cwes(case["cwes"], case["query"], method=method)
    expected = {cid: case["scores"][method].get(cid, 0.0) for cid in case["candidates"]}
    assert result.candidate_count == len(case["candidates"])
    assert {r["capec_id"] for r in result.results} == set(case["candidates"])
    assert {r["capec_id"]: r["score"] for r in result.results} == pytest.approx(expected, abs=1e-12)
    tie = (
        (lambda cid: cid)
        if method == "fastapi_tfidf_legacy"
        else (lambda cid: int(cid.split("-")[1]))
    )
    assert [r["capec_id"] for r in result.results] == sorted(
        expected, key=lambda cid: (-expected[cid], tie(cid))
    )
    if method == "fastapi_tfidf_legacy":
        assert [r["capec_id"] for r in result.results if r["score"] > 0] == case[
            "legacy_fastapi_positive_order"
        ]
    assert (
        result.model_dump()
        == service.select_for_cwes(case["cwes"], case["query"], method=method).model_dump()
    )
    json.dumps(result.model_dump(), allow_nan=False)
