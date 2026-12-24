"""GUI demo uses local CVE data and persisted static evidence only."""

import json

import pytest

pytest.importorskip("flask")

from gui.app import create_app


@pytest.fixture
def client(tmp_path):
    app = create_app(enable_generation=False, enable_nvd_lookup=False)
    app.config["E2E_OUTPUT_ROOT"] = str(tmp_path / "runs")
    return app.test_client(), tmp_path / "runs"


def start(client, cve_id="CVE-2021-41773"):
    response = client.post("/demo/workspace", data={"cve_id": cve_id})
    assert response.status_code == 303
    return response.headers["Location"], response


def test_real_local_cve_end_to_end_static_demo_reload_and_exports(client):
    web, runs = client
    assert web.get("/demo/workspace").status_code == 200
    location, _ = start(web)
    page = web.get(location)
    assert page.status_code == 200
    for marker in (
        "CVE-2021-41773",
        "CWE-22",
        "CAPEC-126",
        "DEMO_FALLBACK",
        "WORKFLOW_INCOMPLETE",
        "LAB_IMAGE_UNVERIFIED",
        "EXECUTION_NOT_IMPLEMENTED",
        "NOT_RUN",
        "report JSON",
        "report Markdown",
        "PoC draft",
        "Generated exploit code",
        "Download exploit code (.py)",
        "NOT_EXECUTED",
    ):
        assert marker in page.text
    run_id = location.rsplit("/", 1)[-1]
    assert (runs / run_id / "evidence_manifest.json").is_file()
    json_response = web.get(location + "/download/json")
    markdown_response = web.get(location + "/download/md")
    workflow_response = web.get(location + "/download/workflow")
    poc_response = web.get(location + "/download/poc")
    exploit_response = web.get(location + "/download/exploit")
    assert (
        json_response.status_code
        == markdown_response.status_code
        == workflow_response.status_code
        == poc_response.status_code
        == exploit_response.status_code
        == 200
    )
    assert exploit_response.mimetype == "text/x-python"
    assert "attachment" in exploit_response.headers["Content-Disposition"]
    assert ".py" in exploit_response.headers["Content-Disposition"]
    assert "Generated reference exploit code for CVE-2021-41773" in exploit_response.text
    compile(exploit_response.text, "generated_exploit.py", "exec")
    poc = poc_response.get_json()
    assert poc["execution_status"] == "NOT_EXECUTED"
    assert poc["steps"] and all("127.0.0.1" in step["command"] for step in poc["steps"])
    assert "attachment" in json_response.headers["Content-Disposition"]
    report = json_response.get_json()
    assert report["analysis"]["resolution"]["provider"] == "local_retrieval_benchmark"
    assert any(item["source"] == "CWE-22" for item in report["analysis"]["retrieval_contexts"])
    assert report["workflow_source"] == "DEMO_FALLBACK"
    assert report["action_preview"]["status"] == "WORKFLOW_INCOMPLETE"
    assert report["review"]["readiness"] == "BLOCKED_BOTH"
    assert report["execution_status"] == "EXECUTION_NOT_IMPLEMENTED"
    assert report["exploit_code"]["execution_status"] == "NOT_EXECUTED"
    assert report["exploit_code"]["vulnerability_class"] == "path_traversal"
    assert all(item["integrity"] == "MATCH" for item in report["evidence"])
    assert "snippet" not in json_response.text.lower()
    assert "Generated exploit code" in markdown_response.text
    assert "No image, container, exploit" in markdown_response.text
    assert workflow_response.get_json()["provider"] == "reference_workflow"
    assert web.get(f"/demo/runs/{run_id}/actions").status_code == 200
    # A fresh client instance reads the same persisted run and never trusts session state.
    restarted = create_app(enable_generation=False, enable_nvd_lookup=False)
    restarted.config["E2E_OUTPUT_ROOT"] = str(runs)
    assert restarted.test_client().get(location).status_code == 200


def test_unknown_or_invalid_cve_reports_clear_error_without_creating_run(client):
    web, runs = client
    unknown = web.post("/demo/workspace", data={"cve_id": "CVE-2099-9999"})
    invalid = web.post("/demo/workspace", data={"cve_id": "bad"})
    assert unknown.status_code == 404
    assert "is not in the local CVE benchmark or T8 test demo set" in unknown.text
    assert invalid.status_code == 422
    assert "CVE ID" in invalid.text
    assert not runs.exists()


def test_other_real_benchmark_cve_gets_static_reference_outputs(client):
    web, _ = client
    location, _ = start(web, "CVE-2021-44228")
    page = web.get(location)
    assert page.status_code == 200
    assert "Not a T8 test sample" in page.text
    assert "Static reference only; no lab configured or started" in page.text
    report = web.get(location + "/download/json").get_json()
    assert report["cve_id"] == "CVE-2021-44228"
    assert report["demo_split"] == ""
    assert report["workflow_source"] == "DEMO_FALLBACK"
    assert report["workflow"]["provider"] == "reference_workflow"
    assert report["workflow"]["lab_id"] == ""
    assert report["preflight"] is None
    assert report["review"] is None
    assert report["poc"]["execution_status"] == "NOT_EXECUTED"
    assert report["exploit_code"]["execution_status"] == "NOT_EXECUTED"
    assert report["exploit_code"]["vulnerability_class"] == "command_injection"
    assert web.get(location + "/download/workflow").status_code == 200
    assert web.get(location + "/download/poc").status_code == 200
    exploit_response = web.get(location + "/download/exploit")
    assert exploit_response.status_code == 200
    compile(exploit_response.text, "generated_exploit.py", "exec")


def test_tampered_run_evidence_blocks_page_and_download(client):
    web, runs = client
    location, _ = start(web)
    run_id = location.rsplit("/", 1)[-1]
    path = runs / run_id / "workflow.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["cve_id"] = "CVE-2099-9999"
    path.write_text(json.dumps(data), encoding="utf-8")
    assert web.get(location).status_code == 409
    assert web.get(location + "/download/json").status_code == 409


class _FakeStage2:
    name = "t5-stage2"

    def __init__(self):
        self.calls = []

    def suggest(self, cve):
        self.calls.append(cve.cve_id)
        return {
            "status": "STAGE2_MODEL_OUTPUT",
            "verified_mapping": False,
            "cve_id": cve.cve_id,
            "phases": {"Explore": ["recon candidate"], "Experiment": [], "Exploit": []},
            "raw_text": "Explore: recon candidate",
            "checkpoint_id": "fake",
            "checkpoint_sha256": "deadbeef",
        }


def _stage2_app(tmp_path, fake):
    app = create_app(enable_generation=False, enable_nvd_lookup=False, stage2_generator=fake)
    app.config["E2E_OUTPUT_ROOT"] = str(tmp_path / "runs")
    app.config["STAGE2_OUTPUT_ROOT"] = str(tmp_path / "stage2")
    return app


def test_stage2_suggestions_persist_reload_and_detect_tampering(tmp_path):
    fake = _FakeStage2()
    web = _stage2_app(tmp_path, fake).test_client()
    location, _ = start(web)
    run_id = location.rsplit("/", 1)[-1]
    assert "Run Stage 2 mapping suggestions" in web.get(location).text
    assert web.post(location + "/stage2").status_code == 303
    assert fake.calls == ["CVE-2021-41773"]
    page = web.get(location)
    assert "STAGE2_MODEL_OUTPUT" in page.text
    assert "recon candidate" in page.text
    # A fresh app instance re-reads the persisted file, never session state.
    restarted = _stage2_app(tmp_path, None)
    assert "recon candidate" in restarted.test_client().get(location).text
    # Tampering with the persisted suggestions hides them (digest mismatch).
    path = tmp_path / "stage2" / run_id / "stage2_suggestions.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["phases"]["Explore"] = ["tampered"]
    path.write_text(json.dumps(data), encoding="utf-8")
    assert "tampered" not in restarted.test_client().get(location).text


def test_stage2_route_requires_local_request(tmp_path):
    web = _stage2_app(tmp_path, _FakeStage2()).test_client()
    location, _ = start(web)
    response = web.post(location + "/stage2", headers={"Origin": "https://evil.example"})
    assert response.status_code == 403


def test_stage2_route_reports_unconfigured_checkpoint(tmp_path):
    web = _stage2_app(tmp_path, None).test_client()
    location, _ = start(web)
    response = web.post(location + "/stage2")
    assert response.status_code == 503
    assert "Stage 2 checkpoint is not configured" in response.text


@pytest.mark.parametrize(
    "kwargs",
    [
        {"environ_overrides": {"REMOTE_ADDR": "192.0.2.1"}},
        {"headers": {"Host": "evil.example"}},
        {"headers": {"Origin": "https://evil.example"}},
        {"headers": {"Sec-Fetch-Site": "cross-site"}},
    ],
)
def test_workspace_write_requires_local_request(client, kwargs):
    web, runs = client
    response = web.post("/demo/workspace", data={"cve_id": "CVE-2021-41773"}, **kwargs)
    assert response.status_code == 403
    assert not runs.exists()


def test_t8_test_demo_cve_shows_split_badge(tmp_path):
    app = create_app(enable_generation=False, enable_nvd_lookup=False)
    app.config["E2E_OUTPUT_ROOT"] = str(tmp_path / "runs")
    web = app.test_client()
    location, _ = start(web, "CVE-2000-1205")
    page = web.get(location)
    assert page.status_code == 200
    assert "T8 test (group-disjoint, seed 42)" in page.text
    assert "never used for training" in page.text
    report = web.get(location + "/download/json").get_json()
    assert report["demo_split"] == "T8 test (group-disjoint, seed 42)"


def test_default_demo_workspace_opens_on_t8_test_samples(client):
    web, _ = client
    page = web.get("/demo/workspace")
    assert page.status_code == 200
    assert 'value="CVE-2000-1205"' in page.text
    assert "CVE-1999-0022" in page.text
    assert "CVE-2002-2305" in page.text
    assert "T8 seed-42 group-disjoint test split" in page.text
    assert "CVE-2021-41773 is the Apache lab demo only" in page.text


def test_legacy_seed45_demo_benchmark_is_labelled_unverified(tmp_path):
    legacy = tmp_path / "legacy.json"
    legacy.write_text(
        json.dumps(
            {
                "cases": [
                    {
                        "cve_id": "CVE-2000-1205",
                        "query": "Legacy demo label check only.",
                        "dataset_split": "seed-45 legacy (PROVENANCE_UNVERIFIED)",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    app = create_app(
        enable_generation=False,
        enable_nvd_lookup=False,
        demo_benchmark_path=legacy,
    )
    app.config["E2E_OUTPUT_ROOT"] = str(tmp_path / "runs")
    web = app.test_client()
    location, _ = start(web, "CVE-2000-1205")
    page = web.get(location)
    assert "seed-45 legacy (PROVENANCE_UNVERIFIED)" in page.text
    assert "do not present as test evidence" in page.text


class _StubNvd:
    def __init__(self, result=None, error=None):
        self.result = result
        self.error = error
        self.calls = []

    def fetch_cve(self, cve_id):
        self.calls.append(cve_id)
        if self.error:
            raise self.error
        return self.result


def test_arbitrary_cve_from_optional_nvd_lookup(tmp_path):
    stub = _StubNvd(
        result={
            "cve": {
                "id": "CVE-2026-12345",
                "vulnStatus": "Analyzed",
                "published": "2026-12-01T00:00:00.000",
                "descriptions": [{"lang": "en", "value": "NVD description for arbitrary CVE."}],
                "weaknesses": [{"description": [{"lang": "en", "value": "CWE-78"}]}],
            }
        }
    )
    app = create_app(enable_generation=False, nvd_client=stub, enable_nvd_lookup=True)
    app.config["E2E_OUTPUT_ROOT"] = str(tmp_path / "runs")
    web = app.test_client()
    response = web.post("/demo/workspace", data={"cve_id": "CVE-2026-12345"})
    assert response.status_code == 303
    location = response.headers["Location"]
    page = web.get(location)
    assert page.status_code == 200
    assert "NVD API 2.0" in page.text
    assert "Not a T8 test sample" in page.text
    json_response = web.get(location + "/download/json")
    report = json_response.get_json()
    assert stub.calls == ["CVE-2026-12345"]
    assert "snippet" not in json_response.text.lower()
    assert report["demo_split"] == ""
    assert report["analysis"]["record_kind"] == "nvd_live"
    assert report["analysis"]["resolution"]["provider"] == "NVD API 2.0"
    assert report["analysis"]["resolution"]["source_record_id"] == "CVE-2026-12345"
    assert report["analysis"]["description"] == "NVD description for arbitrary CVE."
    assert report["analysis"]["cwe"]["cwe_ids"] == ["CWE-78"]
    assert report["workflow"]["provider"] == "reference_workflow"
    assert report["workflow"]["cve_id"] == "CVE-2026-12345"
    assert report["poc"]["execution_status"] == "NOT_EXECUTED"
    assert report["exploit_code"]["execution_status"] == "NOT_EXECUTED"
    assert report["exploit_code"]["vulnerability_class"] == "command_injection"
    assert web.get(location + "/download/workflow").status_code == 200
    assert web.get(location + "/download/poc").status_code == 200
    assert web.get(location + "/download/exploit").status_code == 200


def test_arbitrary_cve_with_unverified_description_fallback(client):
    web, _ = client
    description = "Unverified pasted description for a CVE outside local data."
    response = web.post(
        "/demo/workspace",
        data={"cve_id": "CVE-2099-9999", "description": description},
    )
    assert response.status_code == 303
    location = response.headers["Location"]
    page = web.get(location)
    assert page.status_code == 200
    assert "UNVERIFIED DESCRIPTION INPUT" in page.text
    assert "user_input" in page.text
    assert "Not a T8 test sample" in page.text
    json_response = web.get(location + "/download/json")
    report = json_response.get_json()
    assert report["cve_id"] == "CVE-2099-9999"
    assert report["demo_split"] == ""
    assert report["analysis"]["record_kind"] == "description_only"
    assert report["analysis"]["resolution"]["provider"] == "user_input"
    assert report["analysis"]["description"] == description
    assert report["analysis"]["cwe"]["cwe_ids"] == []
    assert report["workflow"]["provider"] == "reference_workflow"
    assert report["workflow"]["lab_id"] == ""
    assert description in report["workflow"]["steps"][0]["detail"]
    assert report["poc"]["execution_status"] == "NOT_EXECUTED"
    assert report["exploit_code"]["execution_status"] == "NOT_EXECUTED"
    assert report["exploit_code"]["source"] == "GENERATED_TEMPLATE"
    assert web.get(location + "/download/workflow").status_code == 200
    assert web.get(location + "/download/poc").status_code == 200
    assert web.get(location + "/download/exploit").status_code == 200
