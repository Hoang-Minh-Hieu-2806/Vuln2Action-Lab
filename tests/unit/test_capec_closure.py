import importlib.util
import json
from pathlib import Path

import pytest

from tests.unit.test_shared_capec_service import CAPEC_XML, CWE_XML
from vuln2action.mapping.shared_capec import (
    RANKING_METHODS,
    RelationshipCatalog,
    SharedCapecService,
)
from vuln2action.mapping.tfidf import TfidfCapecSelector
from vuln2action.retrieval.capec import rank_candidates


def load(tmp_path, capec=CAPEC_XML, cwe=CWE_XML):
    cp, wp = tmp_path / "capec.xml", tmp_path / "cwe.xml"
    if capec is not None:
        cp.write_text(capec, encoding="utf-8")
    if cwe is not None:
        wp.write_text(cwe, encoding="utf-8")
    return RelationshipCatalog.load(cp, cwe_catalog_path=wp)


@pytest.mark.parametrize(
    "xml",
    [
        None,
        "",
        "<bad",
        "<wrong/>",
        "<Attack_Pattern_Catalog/>",
        CAPEC_XML.replace('ID="10"', 'ID="bad"'),
        CAPEC_XML.replace('CWE_ID="89"', 'CWE_ID="bad"'),
        CAPEC_XML.replace('CWE_ID="89"', 'CWE_ID="99999"'),
    ],
)
def test_invalid_sources_fail_explicitly(tmp_path, xml):
    with pytest.raises((OSError, ValueError)):
        load(tmp_path, capec=xml)


def test_missing_cwe_is_an_explicit_validation_warning(tmp_path):
    service = SharedCapecService(load(tmp_path, cwe=None))
    result = service.select_for_cwes(["CWE-89"])
    assert not result.source_provenance["cwe_catalog_available"]
    assert any("integrity" in warning for warning in result.warnings)


@pytest.mark.parametrize("method", RANKING_METHODS)
@pytest.mark.parametrize("query", ["SQL injection", "", "the", "??? queryManipulation"])
def test_reference_equivalence(tmp_path, method, query):
    catalog = load(tmp_path)
    service = SharedCapecService(catalog)
    result = service.select_for_cwes(["CWE-89", "CWE-89"], query, method=method)
    ids = [row["capec_id"] for row in result.results]
    if method == "flask_tfidf_legacy":
        expected = TfidfCapecSelector(catalog.capec_records).scores(query, ids)
    elif method == "fastapi_tfidf_legacy":
        expected = dict(rank_candidates(query, ["CWE-89"], index=service.fastapi_index))
    elif method == "direct_relationship":
        expected = dict.fromkeys(ids, 0.0)
    else:
        path = Path("reports/capec-ranking-evaluation/evaluate_capec_ranking.py")
        spec = importlib.util.spec_from_file_location("c3_reference", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        expected = module.UnifiedTfidf(catalog.capec_records).score(query, ids)
    assert {row["capec_id"]: row["score"] for row in result.results} == pytest.approx(
        {cid: expected.get(cid, 0.0) for cid in ids}, abs=1e-12
    )
    tie = (
        (lambda cid: cid)
        if method == "fastapi_tfidf_legacy"
        else (lambda cid: int(cid.split("-")[1]))
    )
    assert ids == sorted(ids, key=lambda cid: (-expected.get(cid, 0.0), tie(cid)))
    assert result.model_dump() == service.select_for_cwes(["89"], query, method=method).model_dump()
    json.dumps(result.model_dump(), allow_nan=False)


@pytest.mark.parametrize("method", RANKING_METHODS)
def test_empty_unknown_and_absent_descriptions(tmp_path, method):
    catalog = load(
        tmp_path,
        capec=CAPEC_XML.replace("SQL injection vulnerability.", "").replace(
            "Manipulates query inputs.", ""
        ),
    )
    service = SharedCapecService(catalog)
    assert service.select_for_cwes([], method=method).status == "MAPPING_UNAVAILABLE"
    assert service.select_for_cwes(["CWE-99999"], method=method).results == ()
    result = service.select_for_cwes(["CWE-89"], "", method=method)
    assert result.candidate_count == 2
    json.dumps(result.model_dump(), allow_nan=False)


def test_nonfinite_scores_are_sanitized_before_sort(tmp_path, monkeypatch):
    service = SharedCapecService(load(tmp_path))
    monkeypatch.setattr(
        service, "_scores", lambda *a: {"CAPEC-10": float("nan"), "CAPEC-11": float("inf")}
    )
    result = service.select_for_cwes(["CWE-89"])
    assert [row["score"] for row in result.results] == [0.0, 0.0]
    json.dumps(result.model_dump(), allow_nan=False)


def test_missing_metadata_is_not_silently_discarded(tmp_path):
    from dataclasses import replace

    catalog = load(tmp_path)
    with pytest.raises(ValueError, match="Missing CAPEC metadata"):
        SharedCapecService(replace(catalog, capec_records={}))
    with pytest.raises(ValueError, match="references missing metadata"):
        SharedCapecService(
            replace(catalog, capec_records={"CAPEC-10": catalog.capec_records["CAPEC-10"]})
        )


def test_blank_metadata_documents_stay_in_legacy_flask_corpus(tmp_path):
    from dataclasses import replace

    catalog = load(tmp_path)
    records = dict(catalog.capec_records)
    records["CAPEC-11"] = records["CAPEC-11"].model_copy(update={"name": "", "description": ""})
    service = SharedCapecService(replace(catalog, capec_records=records))
    reference = TfidfCapecSelector(records)
    assert service.flask_selector.capec_ids == reference.capec_ids
    assert service.flask_selector.scores("SQL", records) == pytest.approx(
        reference.scores("SQL", records)
    )


def test_fastapi_preserves_legacy_name_whitespace_normalization(tmp_path):
    from vuln2action.retrieval.capec import parse_capec_related_weaknesses

    catalog = load(tmp_path, capec=CAPEC_XML.replace("SQL Injection", "SQL   Injection"))
    service = SharedCapecService(catalog)
    legacy = parse_capec_related_weaknesses(tmp_path / "capec.xml")
    assert service.fastapi_index.documents["CAPEC-10"].name == legacy[0].name
