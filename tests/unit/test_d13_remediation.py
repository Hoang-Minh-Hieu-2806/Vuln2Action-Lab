from __future__ import annotations

from html.parser import HTMLParser
from pathlib import Path

import pytest

pytest.importorskip("flask")
pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from api.main import create_app as create_fastapi_app
from gui.app import _validated_http_url
from gui.app import create_app as create_flask_app
from vuln2action.domain import CapecRecord, CapecStep, CveRecord
from vuln2action.mapping.shared_capec import (
    RelationshipCatalog,
    SharedCapecService,
    normalize_cwe_id,
)
from vuln2action.pipeline.analyze import _resolve_capec_full
from vuln2action.retrieval.capec import CapecDocument, build_capec_index
from vuln2action.utils.filesystem import write_json, write_jsonl


def _write_catalog(root: Path) -> RelationshipCatalog:
    capec_xml = root / "capec.xml"
    capec_xml.write_text(
        """<Attack_Pattern_Catalog><Attack_Patterns>
        <Attack_Pattern ID="5" Name="Deprecated access control" Status="Deprecated">
          <Description>Authorization access control attack.</Description>
          <Related_Weaknesses><Related_Weakness CWE_ID="285"/></Related_Weaknesses>
        </Attack_Pattern>
        <Attack_Pattern ID="10" Name="Active access control" Status="Stable">
          <Description>Authorization access control weakness.</Description>
          <Related_Weaknesses><Related_Weakness CWE_ID="285"/></Related_Weaknesses>
        </Attack_Pattern>
        <Attack_Pattern ID="2" Name="Shared weakness" Status="Active">
          <Description>Authorization and input validation weakness.</Description>
          <Related_Weaknesses>
            <Related_Weakness CWE_ID="285"/>
            <Related_Weakness CWE_ID="89"/>
            <Related_Weakness CWE_ID="89"/>
          </Related_Weaknesses>
        </Attack_Pattern>
        <Attack_Pattern ID="8" Name="Input validation" Status="Active">
          <Description>Input validation weakness.</Description>
          <Related_Weaknesses><Related_Weakness CWE_ID="89"/></Related_Weaknesses>
        </Attack_Pattern>
        </Attack_Patterns></Attack_Pattern_Catalog>""",
        encoding="utf-8",
    )
    cwe_xml = root / "cwe.xml"
    cwe_xml.write_text(
        """<Weakness_Catalog><Weaknesses>
        <Weakness ID="89" Name="SQL Injection"/>
        <Weakness ID="285" Name="Improper Authorization"/>
        </Weaknesses></Weakness_Catalog>""",
        encoding="utf-8",
    )
    return RelationshipCatalog.load(capec_xml, cwe_catalog_path=cwe_xml)


@pytest.fixture
def catalog(tmp_path: Path) -> RelationshipCatalog:
    return _write_catalog(tmp_path)


def test_cwe_normalizer_is_shared_and_handles_valid_and_invalid_inputs() -> None:
    for value in ("89", "CWE-89", "cwe-89", " CWE-89 "):
        assert normalize_cwe_id(value) == "CWE-89"
    assert normalize_cwe_id("CWE-0089") == "CWE-89"
    assert normalize_cwe_id("CWE-0") == "CWE-0"
    assert normalize_cwe_id("CWE-999999") == "CWE-999999"
    for value in (None, 89, "", "abc", "CWE-", "CWE-89junk"):
        assert normalize_cwe_id(value) is None


def test_capec_index_and_selection_use_same_cwe_normalization() -> None:
    index = build_capec_index(
        [
            CapecDocument(
                capec_id="CAPEC-1",
                name="SQL injection",
                cwe_ids=["89", "cwe-0089", " CWE-89 ", "CWE-"],
            )
        ]
    )
    assert index.candidates_for_cwes(["89"]) == ["CAPEC-1"]
    assert index.candidates_for_cwes([" CWE-89 "]) == ["CAPEC-1"]
    assert index.candidates_for_cwes(["CWE-0", "CWE-999999", "abc", None]) == []
    assert index.candidates_for_cwes(None) == []


def test_candidate_pool_preserves_canonical_contract_and_applies_status_policy(
    catalog: RelationshipCatalog,
) -> None:
    service = SharedCapecService(catalog)
    cve = CveRecord(
        cve_id="CVE-2024-0285", description="authorization access control", cwe=["CWE-285"]
    )

    default_mapping, _, default_payload = _resolve_capec_full(
        cve, method="direct_relationship", service=service
    )
    assert default_mapping is not None
    assert default_mapping.candidates == ["CAPEC-10", "CAPEC-2", "CAPEC-5"]
    assert {row["capec_id"] for row in default_payload["results"]} == {
        "CAPEC-2",
        "CAPEC-5",
        "CAPEC-10",
    }
    assert "CAPEC-5" in default_mapping.candidates

    filtered_service = SharedCapecService(catalog, status_policy="exclude_deprecated_obsolete")
    filtered_mapping, _, filtered_payload = _resolve_capec_full(
        cve, method="direct_relationship", service=filtered_service
    )
    assert filtered_mapping is not None
    assert filtered_mapping.candidates == ["CAPEC-10", "CAPEC-2"]
    assert {row["capec_id"] for row in filtered_payload["results"]} == {
        "CAPEC-2",
        "CAPEC-10",
    }
    assert "CAPEC-5" not in filtered_mapping.candidates
    assert filtered_payload["source_provenance"]["status_policy"] == ("exclude_deprecated_obsolete")


def test_candidate_pool_handles_missing_multiple_duplicate_and_ordered_cwes(
    catalog: RelationshipCatalog,
) -> None:
    service = SharedCapecService(catalog)
    assert service.candidates_for_cwes(["CWE-999999"]) == []
    assert service.candidates_for_cwes([]) == []
    assert service.candidates_for_cwes(None) == []
    expected = ["CAPEC-10", "CAPEC-2", "CAPEC-5", "CAPEC-8"]
    assert service.candidates_for_cwes(["89", "CWE-89", "285", "CWE-285"]) == expected
    assert service.candidates_for_cwes(["CWE-285", "CWE-89"]) == expected
    assert service.candidates_for_cwes(["CWE-285", "CWE-89"]) == expected
    selection = service.select_for_cwes(
        ["89", "CWE-89", "285", "CWE-285"], method="direct_relationship"
    )
    assert selection.candidate_count == len(expected)
    assert {row["capec_id"] for row in selection.results} == set(expected)
    assert catalog.duplicate_count == 1
    assert "CAPEC-2" in service.candidates_for_cwes(["CWE-89"])
    selection = service.select_for_cwes(["CWE-0", "abc"], method="direct_relationship")
    assert selection.status == "MAPPING_UNAVAILABLE"
    assert selection.results == ()
    assert any("Ignored invalid CWE identifiers" in warning for warning in selection.warnings)


def test_no_cwe_mapping_does_not_create_a_mapping(catalog: RelationshipCatalog) -> None:
    mapping, note, payload = _resolve_capec_full(
        CveRecord(cve_id="CVE-2024-9999", description="unknown issue", cwe=["CWE-999999"]),
        method="direct_relationship",
        service=SharedCapecService(catalog),
    )
    assert mapping is None
    assert "no CAPEC candidates" in note
    assert payload["status"] == "MAPPING_UNAVAILABLE"
    assert payload["results"] == []


def _write_gui_dataset(root: Path, source_url: object) -> tuple[Path, Path]:
    cve = CveRecord(
        cve_id="CVE-2024-0001",
        description="authorization access control issue",
        cwe=["CWE-285"],
    )
    capec = CapecRecord(
        capec_id="CAPEC-2",
        name="Shared weakness",
        description="Authorization and input validation weakness.",
        execution_flow=[
            CapecStep(
                step=1,
                phase="Explore",
                description="Review the local reference.",
                techniques=["Spidering"],
            )
        ],
    )
    write_jsonl(root / "cves.jsonl", [cve.model_dump(mode="json")])
    write_json(root / "capec.json", [capec.model_dump(mode="json")])
    write_jsonl(
        root / "cve_capec_candidates.jsonl",
        [{"cve_id": cve.cve_id, "cwe_id": "CWE-285", "candidate_capec_ids": ["CAPEC-2"]}],
    )
    write_jsonl(
        root / "cve2capec_reference.jsonl", [{"cve_id": cve.cve_id, "capec_ids": ["CAPEC-2"]}]
    )
    write_json(
        root / "splits.json",
        {"train": [cve.cve_id], "validation": [], "capec_eval_100": [], "human_eval_20": []},
    )
    technique_map = root / "technique-map.jsonl"
    write_jsonl(
        technique_map,
        [
            {
                "technique": "Spidering",
                "exploit_id": "EDB-1",
                "description": "Reference metadata",
                "score": 0.8,
                "exploit_code_snippet": "RAW_SECRET_SNIPPET",
                "exploit_code_source_url": source_url,
            }
        ],
    )
    return root / "capec.xml", technique_map


class _AnchorParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "a":
            self.hrefs.extend(
                value for name, value in attrs if name == "href" and value is not None
            )


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/source",
        "http://example.com/source",
        "https://example.com/source?a=1&b=2",
        "https://example.com/source#section",
        "https://example.com/path%2Fsegment",
        "HTTPS://example.com/source",
        "https://[2001:db8::1]/source",
    ],
)
def test_source_url_validator_accepts_absolute_http_urls(url: str) -> None:
    assert _validated_http_url(url) == url


@pytest.mark.parametrize(
    "url",
    [
        "javascript:alert(1)",
        "JaVaScRiPt:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "vbscript:msgbox(1)",
        "file:///etc/passwd",
        "//example.com/path",
        "/relative/path",
        "",
        None,
        7,
        [],
        {},
        "https://",
        "https:///path",
        "https://example.com:invalid/path",
        "https://example.com:99999/path",
        "https://example..com/path",
        "https://-example.com/path",
        "https://example-.com/path",
        "https://[not-ipv6]/path",
        "https://user@example.com/path",
        "https://example.com./path ",
        " https://example.com/path",
        "\nhttps://example.com/path",
        "https://example.com/\npath",
        "ftp://example.com/file",
    ],
)
def test_source_url_validator_rejects_unsafe_or_malformed_values(url: object) -> None:
    assert _validated_http_url(url) is None


@pytest.mark.parametrize(
    ("source_url", "expected_href"),
    [
        ("https://example.com/source?a=1&b=2#section", True),
        ("javascript:alert(1)", False),
        ("data:text/html,<script>alert(1)</script>", False),
        ('https://example.com/" onmouseover="alert(1)', False),
        (" https://example.com/source", False),
        (None, False),
        ({"href": "https://example.com"}, False),
    ],
)
def test_rendered_gui_only_links_validated_source_urls(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    catalog: RelationshipCatalog,
    source_url: object,
    expected_href: bool,
) -> None:
    from vuln2action.mapping.shared_capec import RelationshipCatalog as CatalogType

    monkeypatch.setattr(CatalogType, "load", lambda *args, **kwargs: catalog)
    capec_xml, technique_map = _write_gui_dataset(tmp_path, source_url)
    app = create_flask_app(
        tmp_path,
        technique_map_path=technique_map,
        capec_xml_path=capec_xml,
        capec_ranking_method="direct_relationship",
        enable_generation=False,
        enable_nvd_lookup=False,
    )
    html = (
        app.test_client().post("/analyze", data={"cve_id": "CVE-2024-0001"}).get_data(as_text=True)
    )
    parser = _AnchorParser()
    parser.feed(html)
    if expected_href:
        assert parser.hrefs.count(source_url) == 1
        assert 'rel="noopener noreferrer"' in html
    else:
        assert not any(
            value.startswith(("javascript:", "data:", "vbscript:", "file:"))
            for value in parser.hrefs
        )
        assert "Source link unavailable" in html
        if isinstance(source_url, str):
            assert source_url not in html
    assert "RAW_SECRET_SNIPPET" not in html
    assert "onerror=" not in html.lower()
    assert "onmouseover=" not in html.lower()


@pytest.mark.parametrize(
    ("cwe", "expected_pool"),
    [
        (["89"], ["CAPEC-2", "CAPEC-8"]),
        (["CWE-285"], ["CAPEC-10", "CAPEC-2"]),
    ],
)
def test_flask_and_fastapi_share_cwe_normalization_and_candidate_policy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    catalog: RelationshipCatalog,
    cwe: list[str],
    expected_pool: list[str],
) -> None:
    from importlib import import_module

    from vuln2action.generation.rule_based import RuleBasedGenerator

    pipeline_module = import_module("vuln2action.pipeline.analyze")
    monkeypatch.setattr(pipeline_module, "get_generator", lambda _: RuleBasedGenerator())
    monkeypatch.setattr(pipeline_module, "build_contexts_for_cve", lambda *args, **kwargs: [])
    monkeypatch.setattr(RelationshipCatalog, "load", lambda *args, **kwargs: catalog)
    monkeypatch.setenv("V2A_CAPEC_STATUS_POLICY", "exclude_deprecated_obsolete")
    monkeypatch.setenv("V2A_CAPEC_RANKING_METHOD", "direct_relationship")

    cve = CveRecord(
        cve_id="CVE-2024-0001",
        description="authorization access control issue",
        cwe=cwe,
    )
    write_jsonl(tmp_path / "cves.jsonl", [cve.model_dump(mode="json")])
    records = [
        CapecRecord(capec_id=f"CAPEC-{number}", name=name, description=description)
        for number, name, description in (
            ("2", "Shared weakness", "Authorization and input validation weakness."),
            ("8", "Input validation", "Input validation weakness."),
            ("10", "Active access control", "Authorization access control weakness."),
            ("5", "Deprecated access control", "Authorization access control attack."),
        )
    ]
    write_json(tmp_path / "capec.json", [record.model_dump(mode="json") for record in records])
    write_jsonl(
        tmp_path / "cve_capec_candidates.jsonl",
        [{"cve_id": cve.cve_id, "cwe_id": "89", "candidate_capec_ids": ["CAPEC-2", "CAPEC-8"]}],
    )
    write_jsonl(
        tmp_path / "cve2capec_reference.jsonl",
        [{"cve_id": cve.cve_id, "capec_ids": ["CAPEC-2"]}],
    )
    write_json(
        tmp_path / "splits.json",
        {"train": [cve.cve_id], "validation": [], "capec_eval_100": [], "human_eval_20": []},
    )
    flask = create_flask_app(
        tmp_path,
        capec_ranking_method="direct_relationship",
        capec_status_policy="exclude_deprecated_obsolete",
        enable_generation=False,
        enable_nvd_lookup=False,
    ).test_client()
    fastapi = TestClient(create_fastapi_app())
    flask_payload = flask.get("/api/analyze?cve_id=CVE-2024-0001").get_json()
    api_response = fastapi.post("/analysis", json=cve.model_dump(mode="json"))
    assert api_response.status_code == 200
    fastapi_payload = api_response.json()
    assert flask_payload["capec_selection"]["ranking_method"] == "direct_relationship"
    assert (
        flask_payload["capec_selection"]["results"] == fastapi_payload["capec_selection"]["results"]
    )
    assert fastapi_payload["capec"]["candidates"] == expected_pool
    assert "CAPEC-5" not in fastapi_payload["capec"]["candidates"]
    assert flask_payload["capec_selection"]["source_provenance"]["status_policy"] == (
        "exclude_deprecated_obsolete"
    )
