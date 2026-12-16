import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from api.main import create_app


def test_cve_resolution_api_returns_real_local_record_and_provenance():
    client = TestClient(create_app())

    response = client.get("/cve/resolve/CVE-2021-44228")

    assert response.status_code == 200
    resolution = response.json()["resolution"]
    assert resolution["status"] == "RESOLVED_LOCAL"
    assert resolution["provider"] == "local_retrieval_benchmark"
    assert resolution["source_record_id"] == "RET-007"
    assert resolution["cve"]["cwe"] == [
        "CWE-20",
        "CWE-400",
        "CWE-502",
        "CWE-917",
    ]
    assert resolution["cve"]["description"].startswith("Apache Log4j2 2.0-beta9")


def test_cve_resolution_api_distinguishes_invalid_and_absent_records():
    client = TestClient(create_app())

    invalid = client.get("/cve/resolve/not-a-cve")
    absent = client.get("/cve/resolve/CVE-2099-12345")

    assert invalid.status_code == 422
    assert invalid.json()["detail"]["status"] == "INVALID_CVE_ID"
    assert absent.status_code == 404
    assert absent.json()["detail"]["status"] == "NOT_IN_LOCAL_DATASET"


def test_existing_sample_api_is_unchanged():
    client = TestClient(create_app())

    response = client.get("/cve/CVE-2024-0001")

    assert response.status_code == 200
    assert response.json()["description"].startswith("SAMPLE (fake):")


def test_resolved_analysis_api_withholds_unbound_generic_rule_workflow():
    client = TestClient(create_app())

    response = client.get("/analysis/resolve/CVE-2021-44228")

    assert response.status_code == 200
    result = response.json()
    assert result["resolution"]["source_record_id"] == "RET-007"
    assert result["cwe_mapping"]["cwe_ids"] == [
        "CWE-20",
        "CWE-400",
        "CWE-502",
        "CWE-917",
    ]
    assert result["workflow"]["kind"] == "GENERATION_UNAVAILABLE"
    assert result["workflow"]["provider"] == "unavailable"
    assert result["workflow"]["validation_status"] == "NOT_VALIDATED"
    assert result["workflow"]["record"] is None
    assert "No lab is explicitly associated" in result["workflow"]["reason"]
    assert result["capec_mapping"]["status"] == "AVAILABLE"
    assert result["capec_mapping"]["kind"] == "indirect_cwe_to_capec_prediction"
    assert result["capec_mapping"]["method"] == "tfidf"
    assert result["capec_mapping"]["candidates"]
    assert result["capec_mapping"]["source"].endswith("data\\raw\\capec\\capec_latest.xml")


def test_resolved_analysis_api_does_not_generate_for_unknown_cve():
    client = TestClient(create_app())

    response = client.get("/analysis/resolve/CVE-2099-12345")

    assert response.status_code == 404
    assert response.json()["detail"]["status"] == "NOT_IN_LOCAL_DATASET"
