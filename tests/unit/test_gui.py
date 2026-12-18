from __future__ import annotations

import html
import json
from pathlib import Path

import pytest

pytest.importorskip("flask")

from gui.app import build_generation_view, create_app
from vuln2action.domain import CapecRecord, CapecStep, CveRecord, Workflow, WorkflowStep
from vuln2action.utils.filesystem import write_json, write_jsonl


def _local_reproduction_has_fake_samples(root: Path) -> bool:
    cves = root / "data" / "processed" / "reproduction" / "cves.jsonl"
    if not cves.is_file():
        return False
    with cves.open(encoding="utf-8") as handle:
        ids = {row.get("cve_id") for line in handle if line.strip() and (row := json.loads(line))}
    return "CVE-2024-0001" in ids


def _build_dataset(root: Path) -> tuple[Path, Path]:
    cve = CveRecord(
        cve_id="CVE-2024-0001",
        description="SQL injection in the login form allows database commands.",
        cwe=["CWE-89"],
    )
    capec = CapecRecord(
        capec_id="CAPEC-66",
        name="SQL Injection",
        description="An attacker manipulates SQL queries.",
        execution_flow=[
            CapecStep(
                step=1,
                phase="Explore",
                description="Survey the login form.",
                techniques=["Spidering"],
            ),
            CapecStep(
                step=2,
                phase="Experiment",
                description="Try quote characters.",
                techniques=["Fuzzing"],
            ),
            CapecStep(
                step=3,
                phase="Exploit",
                description="Dump the user table.",
                techniques=["Union query"],
            ),
        ],
    )
    write_jsonl(root / "cves.jsonl", [cve.model_dump(mode="json")])
    write_json(root / "capec.json", [capec.model_dump(mode="json")])
    # GUI flow tests need a matching canonical source, not unrelated live XML.
    (root / "capec.xml").write_text(
        "<Attack_Pattern_Catalog><Attack_Patterns>"
        '<Attack_Pattern ID="66" Name="SQL Injection"><Description>'
        "An attacker manipulates SQL queries.</Description><Related_Weaknesses>"
        '<Related_Weakness CWE_ID="89"/></Related_Weaknesses></Attack_Pattern>'
        "</Attack_Patterns></Attack_Pattern_Catalog>",
        encoding="utf-8",
    )
    write_jsonl(
        root / "cve_capec_candidates.jsonl",
        [{"cve_id": "CVE-2024-0001", "cwe_id": "CWE-89", "candidate_capec_ids": ["CAPEC-66"]}],
    )
    write_jsonl(
        root / "cve2capec_reference.jsonl",
        [{"cve_id": "CVE-2024-0001", "capec_ids": ["CAPEC-66"]}],
    )
    write_json(
        root / "splits.json",
        {"train": ["CVE-2024-0001"], "validation": [], "capec_eval_100": [], "human_eval_20": []},
    )
    predictions = root / "predictions.jsonl"
    write_jsonl(
        predictions,
        [
            {
                "cve_id": "CVE-2024-0001",
                "method": "word2vec",
                "selected_capec_id": "CAPEC-66",
                "score": 0.9,
            }
        ],
    )
    technique_map = root / "technique_exploit_map.jsonl"
    write_jsonl(
        technique_map,
        [
            {
                "technique": "Spidering",
                "exploit_id": "EDB-1",
                "description": "Crawl links.",
                "score": 0.8,
            }
        ],
    )
    return predictions, technique_map


def test_gui_health_and_analyze_api(tmp_path: Path):
    predictions, technique_map = _build_dataset(tmp_path)
    app = create_app(
        tmp_path,
        predictions_path=predictions,
        technique_map_path=technique_map,
        checkpoint_path=tmp_path / "missing-checkpoint",
        capec_xml_path=tmp_path / "capec.xml",
    )
    client = app.test_client()

    health = client.get("/health")
    assert health.status_code == 200
    assert health.get_json()["cves"] == 1
    response = client.get("/api/analyze?cve_id=CVE-2024-0001")
    payload = response.get_json()
    assert response.status_code == 200
    assert payload["selected_capec_id"] == "CAPEC-66"
    assert payload["flow"][0]["steps"][0]["techniques"][0]["exploit_id"] == "EDB-1"
    assert "exploit_code" not in payload["flow"][0]["steps"][0]
    assert "evidence_bundle" not in payload
    assert payload["flow"] == payload["reference_flow"]
    assert payload["generated_flow"] is None
    assert payload["generation_status"]["provider"] == "unavailable"
    assert payload["generation_status"]["status"] == "unavailable"
    assert payload["generation_status"]["reference_is_sample"] is False
    assert "not available" in payload["generation_status"]["reason"]


def test_live_e2e_route_fails_closed_without_explicit_checkpoint(tmp_path: Path):
    predictions, technique_map = _build_dataset(tmp_path)
    app = create_app(
        tmp_path,
        predictions_path=predictions,
        technique_map_path=technique_map,
        checkpoint_path=tmp_path / "missing-checkpoint",
        capec_xml_path=tmp_path / "capec.xml",
    )
    client = app.test_client()

    response = client.post("/demo/run", data={"cve_id": "CVE-2021-41773"})

    assert response.status_code == 503
    assert b"Live T5 generation is unavailable" in response.data
    assert b"MODEL_GENERATED" not in response.data


def test_stage_two_keeps_saved_result_and_labels_live_mode_disabled(tmp_path: Path):
    predictions, technique_map = _build_dataset(tmp_path)
    app = create_app(
        tmp_path,
        predictions_path=predictions,
        technique_map_path=technique_map,
        checkpoint_path=tmp_path / "missing-checkpoint",
        capec_xml_path=tmp_path / "capec.xml",
    )

    response = app.test_client().get("/demo/stage-2")

    assert response.status_code == 200
    assert b"SAVED MODEL-GENERATED RESULT" in response.data
    assert b"LIVE INFERENCE DISABLED" in response.data
    assert b"Exploit is missing" in response.data


def test_live_e2e_route_displays_generated_workflow_without_lab_execution(
    tmp_path: Path, monkeypatch
):
    predictions, technique_map = _build_dataset(tmp_path)

    class FakeT5:
        name = "t5"
        checkpoint = "mock-resume6-checkpoint"
        settings = type("Settings", (), {"allow_download": False})()

        def generate(self, cve, contexts):
            return Workflow(
                cve_id=cve.cve_id,
                provider="t5",
                raw_generation="Explore: inspect configuration\nExperiment: compare behavior",
                generation_metadata={
                    "workflow_source": "MODEL_GENERATED",
                    "generation_status": "SUCCEEDED",
                },
                checkpoint_sha256=(
                    "cc0619fed09cbb8b00c3f692af1d0cecd3bf7a07c46041222233682b9305dab9"
                ),
                checkpoint_provenance_status="HASHED",
                steps=[
                    WorkflowStep(
                        id="explore-1", action="Explore step", detail="inspect configuration"
                    ),
                    WorkflowStep(
                        id="experiment-2", action="Experiment step", detail="compare behavior"
                    ),
                ],
            )

    monkeypatch.setattr(
        "vuln2action.pipeline.e2e.verify_resume6_checkpoint",
        lambda path: {
            "status": "VERIFIED",
            "files": {
                "final/model.safetensors": {
                    "sha256": "cc0619fed09cbb8b00c3f692af1d0cecd3bf7a07c46041222233682b9305dab9"
                }
            },
        },
    )

    app = create_app(
        tmp_path,
        predictions_path=predictions,
        technique_map_path=technique_map,
        generator=FakeT5(),
        capec_xml_path=tmp_path / "capec.xml",
    )
    app.config["E2E_OUTPUT_ROOT"] = str(tmp_path / "runs")
    app.config["E2E_MIN_AVAILABLE_MEMORY_BYTES"] = 0

    response = app.test_client().post("/demo/run", data={"cve_id": "CVE-2021-41773"})

    assert response.status_code == 200
    assert b"MODEL_GENERATED" in response.data
    assert b"INCONCLUSIVE" in response.data
    assert b"missing phases" in response.data.lower()
    assert b"Exploit" in response.data
    assert b"compare behavior" in response.data
    assert b"NOT_RUN" in response.data
    assert list((tmp_path / "runs").iterdir())

    created = app.test_client().post("/api/e2e/runs", json={"cve_id": "CVE-2021-41773"})
    assert created.status_code == 201
    run_id = created.get_json()["run_id"]
    status = app.test_client().get(f"/api/e2e/runs/{run_id}")
    workflow = app.test_client().get(f"/api/e2e/runs/{run_id}/workflow")
    mapping = app.test_client().get(f"/api/e2e/runs/{run_id}/mapping")
    final_report = app.test_client().get(f"/api/e2e/runs/{run_id}/final-report")
    assert status.status_code == workflow.status_code == mapping.status_code == 200
    assert final_report.status_code == 200
    assert final_report.get_json()["reproduction_verdict"] == "NOT_RUN"
    assert workflow.get_json()["raw_generation"].startswith("Explore:")
    assert mapping.get_json()["direct_cve_mapping"]["is_verified_exploit"] is False
    run_page = app.test_client().get(f"/demo/runs/{run_id}")
    assert run_page.status_code == 200
    assert b"Human mapping review" in run_page.data
    assert b"Human workflow feedback" in run_page.data
    assert b"Static lab preflight" in run_page.data
    feedback = app.test_client().post(
        f"/api/e2e/runs/{run_id}/feedback",
        json={
            "status": "HUMAN_REVIEWED",
            "reviewer": "test-reviewer",
            "rationale": "Structure checked; semantics remain unevaluated.",
        },
    )
    assert feedback.status_code == 201
    assert feedback.get_json()["training_export_status"] == "NOT_EXPORTED"
    feedback_events = app.test_client().get(f"/api/e2e/runs/{run_id}/feedback")
    assert feedback_events.status_code == 200
    assert len(feedback_events.get_json()["events"]) == 1
    rejected_review = app.test_client().post(
        f"/api/e2e/runs/{run_id}/mapping-reviews",
        json={
            "edb_id": "EDB-999",
            "decision": "ACCEPT",
            "reviewer": "test-reviewer",
            "rationale": "Unknown EDB record must be rejected.",
        },
    )
    assert rejected_review.status_code == 422
    approval = app.test_client().post(f"/api/e2e/runs/{run_id}/approve")
    assert approval.status_code == 409
    assert approval.get_json()["status"] == "EXECUTION_NOT_IMPLEMENTED"


def test_gui_form_and_unknown_cve(tmp_path: Path):
    predictions, technique_map = _build_dataset(tmp_path)
    app = create_app(
        tmp_path,
        predictions_path=predictions,
        technique_map_path=technique_map,
        checkpoint_path=tmp_path / "missing-checkpoint",
    )
    client = app.test_client()

    page = client.get("/")
    assert page.status_code == 200
    assert b"Vuln2Action" in page.data

    form = client.post("/analyze", data={"cve_id": "CVE-2024-0001"})
    assert form.status_code == 200
    assert b"CAPEC-66" in form.data
    assert b"Reference execution flow" in form.data
    assert b"not T5 output" in form.data
    assert b"Generation status:" in form.data
    assert b"unavailable (unavailable)" in form.data

    missing = client.get("/api/analyze?cve_id=CVE-9999-9999")
    assert missing.status_code == 404
    assert missing.get_json()["error_code"] == "NOT_IN_LOCAL_DATASET"


def test_gui_resolves_real_cve_from_local_retrieval_benchmark(tmp_path: Path):
    predictions, technique_map = _build_dataset(tmp_path)
    app = create_app(
        tmp_path,
        predictions_path=predictions,
        technique_map_path=technique_map,
        checkpoint_path=tmp_path / "missing-checkpoint",
    )
    client = app.test_client()

    response = client.get("/api/analyze?cve_id=CVE-2021-44228")
    payload = response.get_json()

    assert response.status_code == 200
    assert payload["description"].startswith("Apache Log4j2 2.0-beta9")
    assert payload["resolution"]["status"] == "RESOLVED_LOCAL"
    assert payload["resolution"]["provider"] == "local_retrieval_benchmark"
    assert payload["resolution"]["source_record_id"] == "RET-007"
    assert payload["resolution"]["source_snapshot"] == "2026-10-27"
    assert payload["cve_information"]["cwe_ids"] == [
        "CWE-20",
        "CWE-400",
        "CWE-502",
        "CWE-917",
    ]

    page = client.post("/analyze", data={"cve_id": "CVE-2021-44228"})
    assert b"local_retrieval_benchmark" in page.data
    assert b"RET-007" in page.data
    assert b"2026-10-27" in page.data


@pytest.mark.parametrize(
    "cve_id",
    ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"],
)
def test_gui_keeps_all_fake_sample_cves_available(cve_id: str, tmp_path: Path):
    repo_root = Path(__file__).resolve().parents[2]
    app = create_app(
        repo_root / "data" / "processed" / "reproduction",
        checkpoint_path=tmp_path / "missing-checkpoint",
    )

    response = app.test_client().get(f"/api/analyze?cve_id={cve_id}")
    payload = response.get_json()

    assert response.status_code == 200
    assert payload["resolution"]["provider"] == "local_reproduction_dataset"
    assert payload["resolution"]["source_record_id"] == cve_id
    assert payload["description"].startswith("SAMPLE (fake):")


def test_real_cve_capec_mapping_is_indirect_and_uses_cwe_catalog_relations(
    tmp_path: Path,
):
    repo_root = Path(__file__).resolve().parents[2]
    if not _local_reproduction_has_fake_samples(repo_root):
        pytest.skip("local reproduction snapshot differs from the benchmark fixture")
    app = create_app(
        repo_root / "data" / "processed" / "reproduction",
        checkpoint_path=tmp_path / "missing-checkpoint",
    )
    client = app.test_client()

    log4shell = client.get("/api/analyze?cve_id=CVE-2021-44228").get_json()
    struts = client.get("/api/analyze?cve_id=CVE-2017-5638").get_json()
    shellshock = client.get("/api/analyze?cve_id=CVE-2014-6271").get_json()

    assert log4shell["weakness_mapping"]["status"] == "AVAILABLE"
    assert log4shell["weakness_mapping"]["source"].startswith("NVD 2.0 API")
    assert log4shell["capec_mapping"]["kind"] == "indirect_cwe_to_capec_prediction"
    assert log4shell["capec_mapping"]["status"] == "AVAILABLE"
    assert log4shell["selected_capec_id"] in {
        edge["capec_id"] for edge in log4shell["capec_mapping"]["evidence"]
    }
    assert "not CVE→CAPEC ground truth" in log4shell["capec_mapping"]["message"]
    assert log4shell["capec_mapping"]["evidence"]
    assert all(
        set(edge["cwe_ids"]) <= set(log4shell["weakness_mapping"]["cwe_ids"])
        and "MITRE CAPEC XML Related_Weakness" in edge["sources"]
        for edge in log4shell["capec_mapping"]["evidence"]
    )

    assert struts["weakness_mapping"]["cwe_ids"] == ["CWE-755"]
    assert struts["capec_mapping"]["status"] == "MAPPING_UNAVAILABLE"
    assert struts["selected_capec_id"] is None
    assert struts["reference_flow"] == []
    assert shellshock["capec_mapping"]["status"] == "AVAILABLE"
    assert shellshock["capec_mapping"]["evidence"]


def test_description_only_capec_prediction_does_not_claim_cwe_evidence(tmp_path: Path):
    predictions, technique_map = _build_dataset(tmp_path)
    app = create_app(
        tmp_path,
        predictions_path=predictions,
        technique_map_path=technique_map,
        checkpoint_path=tmp_path / "missing-checkpoint",
    )

    response = app.test_client().get(
        "/api/analyze?description=Apache+Log4j2+JNDI+lookup+vulnerability"
    )
    mapping = response.get_json()

    assert response.status_code == 200
    assert mapping["weakness_mapping"]["status"] == "MAPPING_UNAVAILABLE"
    assert mapping["weakness_mapping"]["cwe_ids"] == []
    assert mapping["capec_mapping"]["kind"] == "description_similarity_prediction"
    assert mapping["capec_mapping"]["evidence"] == []


def test_gui_invalid_cve_has_specific_status(tmp_path: Path):
    predictions, technique_map = _build_dataset(tmp_path)
    app = create_app(
        tmp_path,
        predictions_path=predictions,
        technique_map_path=technique_map,
        checkpoint_path=tmp_path / "missing-checkpoint",
    )

    response = app.test_client().get("/api/analyze?cve_id=not-a-cve")

    assert response.status_code == 422
    assert response.get_json()["error_code"] == "INVALID_CVE_ID"


def test_gui_external_source_failure_is_distinct_from_not_local(tmp_path: Path):
    class OfflineNvd:
        def fetch_cve(self, cve_id):
            raise TimeoutError("test timeout")

    predictions, technique_map = _build_dataset(tmp_path)
    app = create_app(
        tmp_path,
        predictions_path=predictions,
        technique_map_path=technique_map,
        checkpoint_path=tmp_path / "missing-checkpoint",
        benchmark_path=tmp_path / "missing-benchmark.json",
        nvd_client=OfflineNvd(),
        enable_nvd_lookup=True,
    )

    response = app.test_client().get("/api/analyze?cve_id=CVE-2099-12345")

    assert response.status_code == 503
    assert response.get_json()["error_code"] == "SOURCE_UNAVAILABLE"
    assert "test timeout" in response.get_json()["error"]


def test_gui_displays_reference_poc_warning_and_omits_empty_code(tmp_path: Path):
    predictions, technique_map = _build_dataset(tmp_path)
    rows = [
        {
            "technique": "Spidering",
            "exploit_id": "EDB-1",
            "description": "Crawl links.",
            "score": 0.8,
            "exploit_code_snippet": "print('reference')",
            "exploit_code_source_url": "https://gitlab.com/example.py",
            "exploit_code_sha256": "abc123",
        },
        {
            "technique": "Fuzzing",
            "exploit_id": "EDB-2",
            "description": "Probe.",
            "score": 0.7,
            "exploit_code_snippet": "",
            "exploit_code_source_url": "",
        },
        {
            "technique": "Unrelated technique",
            "exploit_id": "EDB-3",
            "description": "Unrelated PoC.",
            "score": 0.6,
            "exploit_code_snippet": "unrelated secret text",
            "exploit_code_source_url": "https://gitlab.com/unrelated.py",
            "exploit_code_sha256": "def456",
        },
    ]
    write_jsonl(technique_map, rows)

    class NoTechniqueGenerator:
        def generate_flow(self, cve, contexts):
            from types import SimpleNamespace

            return SimpleNamespace(
                steps=[{"phase": "Explore", "description": "generated", "techniques": []}]
            )

    app = create_app(
        tmp_path,
        predictions_path=predictions,
        technique_map_path=technique_map,
        generator=NoTechniqueGenerator(),
        capec_xml_path=tmp_path / "capec.xml",
    )
    client = app.test_client()
    payload = client.get("/api/analyze?cve_id=CVE-2024-0001").get_json()
    reference_step = payload["reference_flow"][0]["steps"][0]
    assert reference_step["exploit_code"][0]["snippet"] == "print('reference')"
    assert "exploit_code" not in payload["generated_flow"][0]["steps"][0]
    assert payload["evidence_bundle"]["exploit_codes"] == [
        {
            "exploit_id": "EDB-1",
            "sha256": "abc123",
            "source_url": "https://gitlab.com/example.py",
            "snippet": "print('reference')",
        }
    ]
    assert "unrelated secret text" not in str(payload["evidence_bundle"])
    assert payload["generated_flow"][0]["steps"][0]["techniques"] == []
    page = client.post("/analyze", data={"cve_id": "CVE-2024-0001"}).get_data(as_text=True)
    assert "KHÔNG được thực thi trong lab này" in page
    assert "PoC reference metadata only" in page
    assert "EDB-1" in page
    assert "https://gitlab.com/example.py" in page
    assert "print('reference')" not in page
    assert "print(&#39;reference&#39;)" not in page
    assert "unrelated secret text" not in page
    assert "<pre><code></code></pre>" not in page


def test_generation_view_reference_only():
    view = build_generation_view(
        provider="unavailable",
        status="unavailable",
        reason="reference only",
        reference_is_sample=True,
    )
    assert view["generated_flow"] is None
    assert view["status"] == "unavailable"
    assert view["reference_is_sample"] is True


def test_generation_view_generated_successfully():
    flow = [{"phase": "Explore", "steps": []}]
    view = build_generation_view(provider="t5", status="generated", generated_flow=flow)
    assert view["provider"] == "t5"
    assert view["status"] == "generated"
    assert view["generated_flow"] == flow


def test_generation_view_exposes_checkpoint_id():
    view = build_generation_view(
        provider="t5",
        status="generated",
        generated_flow=[{"phase": "Explore", "steps": []}],
        checkpoint_id="checkpoint-42",
    )
    assert view["checkpoint_id"] == "checkpoint-42"
    assert view["provenance_status"] == "UNAVAILABLE"


def test_generation_view_generated_requires_flow():
    with pytest.raises(ValueError):
        build_generation_view(provider="t5", status="generated")


def test_generation_view_failed_requires_reason():
    view = build_generation_view(provider="t5", status="failed", reason="checkpoint load failed")
    assert view["status"] == "failed"
    assert view["generated_flow"] is None
    with pytest.raises(ValueError):
        build_generation_view(provider="t5", status="failed")


def test_generation_view_not_generated():
    view = build_generation_view(provider="rule_based", status="not_generated")
    assert view["provider"] == "rule_based"
    assert view["status"] == "not_generated"
    assert view["generated_flow"] is None


def test_generation_view_sample_flow_is_not_generated():
    view = build_generation_view(
        provider="unavailable",
        status="sample_flow",
        reason="sample CAPEC flow",
        reference_is_sample=True,
    )
    assert view["status"] == "sample_flow"
    assert view["generated_flow"] is None
    assert view["reference_is_sample"] is True


def test_generation_view_t5_unavailable():
    view = build_generation_view(
        provider="t5", status="unavailable", reason="checkpoint unavailable"
    )
    assert view["provider"] == "t5"
    assert view["status"] == "unavailable"
    assert view["generated_flow"] is None


def test_generation_view_simulated_is_distinct_from_generated():
    flow = [{"phase": "Explore", "steps": []}]
    view = build_generation_view(
        provider="simulated",
        status="simulated",
        generated_flow=flow,
        reason="rule-based simulation",
    )
    assert view["provider"] == "simulated"
    assert view["status"] == "simulated"
    assert view["generated_flow"] == flow
    with pytest.raises(ValueError):
        build_generation_view(provider="simulated", status="generated", generated_flow=flow)


class _FakeGenerator:
    def __init__(self) -> None:
        self.calls = 0
        self.last_cve = None
        self.last_contexts = None
        self.checkpoint = "dummy-checkpoint"

    def generate_flow(self, cve: CveRecord, contexts: list[object]) -> object:
        from types import SimpleNamespace

        self.calls += 1
        self.last_cve = cve
        self.last_contexts = contexts
        return SimpleNamespace(
            steps=[
                {
                    "phase": "Explore",
                    "description": "generated survey",
                    "techniques": ["Spidering"],
                },
                {"phase": "Experiment", "description": "generated probe", "techniques": []},
                {"phase": "Exploit", "description": "generated access", "techniques": []},
            ]
        )


def test_gui_generated_flow_wiring(tmp_path: Path) -> None:
    predictions, technique_map = _build_dataset(tmp_path)
    generator = _FakeGenerator()
    app = create_app(
        tmp_path,
        predictions_path=predictions,
        technique_map_path=technique_map,
        generator=generator,
        capec_xml_path=tmp_path / "capec.xml",
    )
    payload = app.test_client().get("/api/analyze?cve_id=CVE-2024-0001").get_json()
    assert payload["generation_status"]["status"] == "generated"
    assert payload["generation_status"]["provider"] == "t5"
    assert "not been validated" in payload["generation_status"]["reason"]
    assert payload["generation_status"]["checkpoint_id"] == "dummy-checkpoint"
    assert payload["generation_status"]["input_protocol"].startswith("CVE description only")
    assert payload["generation_status"]["context_sources"] == ["CAPEC-66"]
    assert generator.last_cve.cwe == []
    assert [context.source for context in generator.last_contexts] == ["CAPEC-66"]
    assert payload["generated_flow"][0]["steps"][0]["description"] == "generated survey"
    assert payload["flow"] == payload["reference_flow"]
    assert generator.calls == 1


def test_gui_checkpoint_from_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    predictions, technique_map = _build_dataset(tmp_path)
    checkpoint = tmp_path / "checkpoint"
    checkpoint.mkdir()
    (checkpoint / "model.safetensors").write_bytes(b"weights")
    fake = _FakeGenerator()
    monkeypatch.setenv("V2A_GUI_CHECKPOINT", str(checkpoint))
    monkeypatch.setattr(
        "vuln2action.generation.t5.T5Generator",
        lambda checkpoint: fake,
    )

    app = create_app(tmp_path, predictions_path=predictions, technique_map_path=technique_map)
    payload = app.test_client().get("/api/analyze?cve_id=CVE-2024-0001").get_json()

    assert payload["generation_status"]["status"] == "generated"
    assert "not been validated" in payload["generation_status"]["reason"]
    assert payload["generated_flow"][0]["steps"][0]["description"] == "generated survey"


def test_gui_displays_saved_resume6_output_without_filling_missing_phase(tmp_path: Path) -> None:
    predictions, technique_map = _build_dataset(tmp_path)
    artifact_path = Path(__file__).resolve().parents[2] / (
        "artifacts/model-generated/resume6-cve-2021-44228-p3.3"
    )
    app = create_app(
        tmp_path,
        predictions_path=predictions,
        technique_map_path=technique_map,
        saved_inference_path=artifact_path,
    )
    client = app.test_client()

    home = client.get("/").get_data(as_text=True)
    response = client.get("/saved-inference/resume6-cve-2021-44228")
    page = response.get_data(as_text=True)

    assert response.status_code == 200
    assert "Open saved Resume6 result" in home
    assert "SAVED MODEL-GENERATED RESULT" in page
    assert "MODEL_GENERATED" in page
    assert "Resume6 T5-base" in page
    assert "Explore — PRESENT" in page
    assert "Experiment — PRESENT" in page
    assert "Exploit — MISSING" in page
    assert "No model-generated step exists for this phase" in page
    assert "NOT EVALUATED" in page
    assert "NOT RUN" in page
    assert "Semantic correctness:</strong> NOT EVALUATED." in page
    assert "CVE relevance:</strong> NOT EVALUATED." in page
    assert "14d5fac215c8786dc6075aca735585260352ef8db36c1e5cf2e7eb04f95191b6" in page
    assert "The fuzzing adversary observes the target system" in page


def test_e2e_guided_demo_routes_and_navigation_render(tmp_path: Path) -> None:
    predictions, technique_map = _build_dataset(tmp_path)
    (tmp_path / "DEMO_FIXTURE.md").write_text("fixture", encoding="utf-8")
    app = create_app(
        tmp_path,
        predictions_path=predictions,
        technique_map_path=technique_map,
        saved_inference_path=Path(__file__).resolve().parents[2]
        / "artifacts/model-generated/resume6-cve-2021-44228-p3.3",
    )
    client = app.test_client()

    home = client.get("/")
    overview = client.get("/demo")
    stage_one = client.get("/demo/stage-1")
    stage_two = client.get("/demo/stage-2")
    stage_three = client.get("/demo/stage-3")
    evidence = client.get("/demo/evidence")

    assert home.status_code == 200 and b"Overview" in home.data
    assert overview.status_code == 200
    assert b"Vul2Action" in overview.data and b"STAGE 1" in overview.data
    assert b"STAGE 2" in overview.data and b"STAGE 3" in overview.data
    assert b"NOT IMPLEMENTED" in overview.data and b"NOT EVALUATED" in overview.data
    assert stage_one.status_code == 200
    assert b"Demo fixture" in stage_one.data and b"CVE-2021-44228" in stage_one.data
    assert b"CVE record absent" in stage_one.data
    assert stage_two.status_code == 200
    assert b"SAVED MODEL-GENERATED RESULT" in stage_two.data
    assert b"Actual inference ran on Kaggle version 3" in stage_two.data
    assert b"Exploit is missing" in stage_two.data
    assert b"Next: Stage 3" in stage_two.data
    artifact_root = Path(__file__).resolve().parents[2] / (
        "artifacts/model-generated/resume6-cve-2021-44228-p3.3"
    )
    parsed = json.loads((artifact_root / "parsed_workflow.json").read_text(encoding="utf-8"))
    rendered_stage_two = html.unescape(stage_two.get_data(as_text=True))
    for step in parsed["steps"]:
        assert step["description"] in rendered_stage_two
    saved_template = (
        Path(__file__).resolve().parents[2] / "gui/templates/saved_inference.html"
    ).read_text(encoding="utf-8")
    assert "The fuzzing adversary observes the target system" not in saved_template
    assert stage_three.status_code == 200
    assert b"NOT RUN" in stage_three.data
    assert b"NO CONNECTED FEEDBACK DATASET BUILDER" in stage_three.data
    assert b"TARGET CAPABILITY, NOT VERIFIED END-TO-END" in stage_three.data
    assert evidence.status_code == 200
    assert b"SHA256SUMS and expected raw, parsed, and ZIP hashes verified" in evidence.data
    assert b"Lab execution: <strong>NOT RUN</strong>" in evidence.data
    saved_template = (
        Path(__file__).resolve().parents[2] / "gui/templates/saved_inference.html"
    ).read_text(encoding="utf-8")
    assert "The fuzzing adversary observes the target system" not in saved_template


def test_e2e_pages_do_not_fallback_when_saved_artifact_is_missing(tmp_path: Path) -> None:
    predictions, technique_map = _build_dataset(tmp_path)
    app = create_app(
        tmp_path,
        predictions_path=predictions,
        technique_map_path=technique_map,
        saved_inference_path=tmp_path / "missing-artifact",
    )
    client = app.test_client()

    stage_two = client.get("/demo/stage-2")
    evidence = client.get("/demo/evidence")

    assert stage_two.status_code == 503
    assert b"Saved inference artifact unavailable" in stage_two.data
    assert b"No reference or generated workflow was substituted" in stage_two.data
    assert evidence.status_code == 503
    assert b"No alternate model output is substituted" in evidence.data
