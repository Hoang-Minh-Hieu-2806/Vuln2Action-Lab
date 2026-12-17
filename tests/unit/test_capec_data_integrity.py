"""Negative fixtures for the C.4.1 integrity boundary; never edit source data."""

import pytest

from tests.unit.test_capec_closure import load
from tests.unit.test_shared_capec_service import CAPEC_XML, CWE_XML
from vuln2action.mapping.shared_capec import SharedCapecService


@pytest.mark.parametrize("cwe", ["", "<bad", "<wrong><Weakness ID='89'/></wrong>",
                               CWE_XML.replace('ID="20"', 'ID="bad"')])
def test_invalid_cwe_catalog_is_not_silently_accepted(tmp_path, cwe):
    with pytest.raises(ValueError):
        load(tmp_path, cwe=cwe)


def test_duplicate_capec_records_are_not_silently_merged(tmp_path):
    with pytest.raises(ValueError, match="Duplicate CAPEC"):
        load(tmp_path, capec=CAPEC_XML.replace('ID="11"', 'ID="10"'))


def test_nonfinite_score_repair_is_disclosed(tmp_path, monkeypatch):
    service = SharedCapecService(load(tmp_path))
    monkeypatch.setattr(service, "_scores", lambda *a: {"CAPEC-10": float("nan")})
    result = service.select_for_cwes(["CWE-89"])
    assert any("nonfinite" in warning.lower() for warning in result.warnings)


def test_unexpected_scorer_failure_is_not_silenced(tmp_path, monkeypatch):
    service = SharedCapecService(load(tmp_path))

    def fail(*a):
        raise ValueError("invalid feature dimensions")

    monkeypatch.setattr(service.flask_selector, "scores", fail)
    with pytest.raises(ValueError, match="invalid feature dimensions"):
        service.select_for_cwes(["CWE-89"], "sql", method="flask_tfidf_legacy")


def test_display_metadata_cannot_change_canonical_ranking(tmp_path):
    catalog = load(tmp_path)
    overlay = {cid: record.model_copy(update={"name": "unrelated", "description": "other"})
               for cid, record in catalog.capec_records.items()}
    canonical = SharedCapecService(catalog)
    displayed = SharedCapecService(catalog, overlay)
    from vuln2action.mapping.shared_capec import RANKING_METHODS
    for method in RANKING_METHODS:
        a = canonical.select_for_cwes(["CWE-89"], "SQL injection", method=method)
        b = displayed.select_for_cwes(["CWE-89"], "SQL injection", method=method)
        assert a.model_dump() == b.model_dump()
