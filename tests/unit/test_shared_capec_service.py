from pathlib import Path

import pytest

from vuln2action.mapping.shared_capec import (
    RANKING_METHODS,
    RelationshipCatalog,
    SharedCapecService,
    normalize_capec_id,
    normalize_cwe_id,
)

CAPEC_XML = """<Attack_Pattern_Catalog Version="3.9" Date="2023-01-24">
<Attack_Patterns>
 <Attack_Pattern ID="10" Name="SQL Injection" Status="Stable"><Description>SQL injection vulnerability.</Description><Related_Weaknesses><Related_Weakness CWE_ID="89"/><Related_Weakness CWE_ID="89"/></Related_Weaknesses></Attack_Pattern>
 <Attack_Pattern ID="11" Name="Query Manipulation" Status="Deprecated"><Description>Manipulates query inputs.</Description><Related_Weaknesses><Related_Weakness CWE_ID="89"/></Related_Weaknesses></Attack_Pattern>
</Attack_Patterns></Attack_Pattern_Catalog>"""
CWE_XML = """<Weakness_Catalog><Weaknesses><Weakness ID="89"/><Weakness ID="20"/></Weaknesses></Weakness_Catalog>"""


def _service(tmp_path: Path) -> SharedCapecService:
    capec = tmp_path / "capec.xml"
    cwe = tmp_path / "cwe.xml"
    capec.write_text(CAPEC_XML, encoding="utf-8")
    cwe.write_text(CWE_XML, encoding="utf-8")
    catalog = RelationshipCatalog.load(capec, cwe_catalog_path=cwe)
    return SharedCapecService(catalog)


def test_identifier_normalization_is_strict():
    assert normalize_cwe_id(" 89 ") == "CWE-89"
    assert normalize_cwe_id("cWe-0089") == "CWE-89"
    assert normalize_cwe_id("CWE-89junk") is None
    assert normalize_capec_id("capec-0010") == "CAPEC-10"
    assert normalize_capec_id("CAPEC-x") is None


def test_xml_relationships_deduplicate_and_retain_provenance(tmp_path: Path):
    service = _service(tmp_path)
    catalog = service.catalog
    assert len(catalog.relationships) == 2
    assert catalog.duplicate_count == 1
    assert catalog.source_version == "3.9"
    assert catalog.source_date == "2023-01-24"
    assert catalog.missing_cwe_references == ()
    assert catalog.relationships[0].relationship_source.startswith("MITRE CAPEC XML")
    assert service.status_for("CAPEC-11") == "Deprecated"


def test_missing_and_corrupt_xml_fail_explicitly(tmp_path: Path):
    with pytest.raises(FileNotFoundError):
        RelationshipCatalog.load(tmp_path / "missing.xml")
    bad = tmp_path / "bad.xml"
    bad.write_text("<bad", encoding="utf-8")
    with pytest.raises(ValueError, match="CAPEC XML parse failed"):
        RelationshipCatalog.load(bad)


@pytest.mark.parametrize("method", RANKING_METHODS)
def test_all_strategies_are_deterministic_and_explainable(tmp_path: Path, method: str):
    service = _service(tmp_path)
    first = service.select_for_cwes(["CWE-89", "89", "bad"], "SQL query injection", method=method)
    second = service.select_for_cwes(["89", "CWE-89"], "SQL query injection", method=method)
    assert [row["capec_id"] for row in first.results] == [row["capec_id"] for row in second.results]
    assert first.candidate_count == 2
    assert first.results[0]["is_direct_relationship"] is True
    assert first.results[0]["relationship_source"] == "MITRE CAPEC XML Related_Weakness"
    assert first.results[0]["ranking_method"] == method
    assert first.results[0]["explanation"]
    assert all(row["score"] == row["score"] for row in first.results)
    assert any("invalid CWE" in warning for warning in first.warnings)


def test_status_filter_is_explicit_and_default_retains_deprecated(tmp_path: Path):
    service = _service(tmp_path)
    default = service.select_for_cwes(["CWE-89"], method="direct_relationship")
    strict = service.select_for_cwes(
        ["CWE-89"], method="direct_relationship", status_policy="exclude_deprecated_obsolete"
    )
    assert {row["capec_id"] for row in default.results} == {"CAPEC-10", "CAPEC-11"}
    assert {row["capec_id"] for row in strict.results} == {"CAPEC-10"}
    assert default.source_provenance["status_policy"] == "include_all"
    assert strict.warnings


def test_empty_and_unknown_cwe_have_explicit_state(tmp_path: Path):
    service = _service(tmp_path)
    result = service.select_for_cwes(["CWE-20"], method="direct_relationship")
    assert result.status == "MAPPING_UNAVAILABLE"
    assert result.results == ()
    assert result.candidate_count == 0
