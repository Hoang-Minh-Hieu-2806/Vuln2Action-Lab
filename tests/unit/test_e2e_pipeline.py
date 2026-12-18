import hashlib
import json
from types import SimpleNamespace

from vuln2action.connectors.cve_resolution import CveResolver
from vuln2action.domain import Workflow, WorkflowStep
from vuln2action.exploitdb import DirectCveMapper
from vuln2action.generation.workflow_validation import validate_workflow
from vuln2action.mapping.exploitdb_service import ExploitMappingService
from vuln2action.pipeline.e2e import RESUME6_EXPECTED, E2EPipelineService, verify_resume6_checkpoint


class FakeGenerator:
    name = "t5"
    checkpoint = "mock-resume6-checkpoint"
    settings = SimpleNamespace(allow_download=False)

    def __init__(self, phases):
        self.phases = phases
        self.calls = 0

    def generate(self, cve, contexts):
        self.calls += 1
        return Workflow(
            cve_id=cve.cve_id,
            provider="t5",
            lab_id=cve.lab_id,
            raw_generation="".join(f"{phase}: observed step\n" for phase in self.phases),
            generation_metadata={
                "workflow_source": "MODEL_GENERATED",
                "generation_status": "SUCCEEDED",
            },
            checkpoint_sha256=RESUME6_EXPECTED["final/model.safetensors"],
            checkpoint_provenance_status="HASHED",
            steps=[
                WorkflowStep(
                    id=f"{phase.lower()}-{index}", action=f"{phase} step", detail="observed step"
                )
                for index, phase in enumerate(self.phases, 1)
            ],
        )


def _resolver(tmp_path):
    benchmark = tmp_path / "benchmark.json"
    benchmark.write_text(
        json.dumps(
            {
                "labels_source": "local benchmark snapshot",
                "cases": [
                    {
                        "case_id": "RET-006",
                        "cve_id": "CVE-2021-41773",
                        "query": "Apache HTTP Server 2.4.49 path traversal vulnerability.",
                        "relevant": ["CWE-22"],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return CveResolver(reproduction_records={}, benchmark_path=benchmark, enable_nvd=False)


def _mock_resume6_verifier(checkpoint):
    return {
        "status": "VERIFIED",
        "files": {
            "final/model.safetensors": {"sha256": RESUME6_EXPECTED["final/model.safetensors"]}
        },
    }


def test_e2e_keeps_missing_exploit_and_stops_before_execution(tmp_path, monkeypatch):
    from vuln2action.reproduction.executor import ReproductionExecutor

    def forbidden(*args, **kwargs):
        raise AssertionError("E2E staging must not execute the lab")

    monkeypatch.setattr(ReproductionExecutor, "execute", forbidden)
    generator = FakeGenerator(["Explore", "Experiment"])
    mapper = DirectCveMapper.from_records(
        [{"edb_id": "123", "title": "metadata only", "codes": "CVE-2021-41773"}]
    )
    result = E2EPipelineService(
        _resolver(tmp_path),
        generator,
        mapping=ExploitMappingService(mapper),
        output_root=tmp_path / "runs",
        min_available_memory_bytes=0,
        checkpoint_verifier=_mock_resume6_verifier,
    ).run("CVE-2021-41773", lab_id="cve-2021-41773-apache")

    assert generator.calls == 1
    assert result["state"] == "INCONCLUSIVE"
    assert result["workflow_validation"]["status"] == "INCOMPLETE"
    assert result["workflow_validation"]["missing_phases"] == ["Exploit"]
    assert result["execution_plan"] is None
    assert result["lab_execution"] == "NOT_RUN"
    assert result["exploit_mapping"]["direct_cve_mapping"]["match_count"] == 1
    assert result["exploit_mapping"]["direct_cve_mapping"]["is_verified_exploit"] is False
    run_dir = tmp_path / "runs" / result["run_id"]
    assert (run_dir / "model_output.txt").read_text(
        encoding="utf-8"
    ) == "Explore: observed step\nExperiment: observed step\n"
    manifest = json.loads((run_dir / "evidence_manifest.json").read_text(encoding="utf-8"))
    final_report = json.loads((run_dir / "final_report.json").read_text(encoding="utf-8"))
    assert final_report["state"] == "INCONCLUSIVE"
    assert final_report["reproduction_verdict"] == "NOT_RUN"
    assert "Exploit" in final_report["workflow_validation"]["missing_phases"]
    for name, metadata in manifest["files"].items():
        data = (run_dir / name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == metadata["sha256"]
        assert len(data) == metadata["size_bytes"]


def test_complete_structure_still_waits_for_adapter_review_without_running_lab(tmp_path):
    generator = FakeGenerator(["Explore", "Experiment", "Exploit"])
    result = E2EPipelineService(
        _resolver(tmp_path),
        generator,
        output_root=tmp_path / "runs",
        min_available_memory_bytes=0,
        checkpoint_verifier=_mock_resume6_verifier,
    ).run("CVE-2021-41773", lab_id="cve-2021-41773-apache")

    assert result["state"] == "AWAITING_MAPPING_REVIEW"
    assert result["workflow_validation"]["status"] == "STRUCTURALLY_VALID"
    assert result["execution_plan"] is None
    assert result["stages"][-1]["status"] == "LAB_IMAGE_UNVERIFIED"
    assert result["lab_preflight"]["checks"]["docker_invoked"] is False
    assert result["lab_execution"] == "NOT_RUN"
    assert result["reproduction_verdict"] == "NOT_RUN"


def test_resource_gate_blocks_t5_before_generator_call(tmp_path):
    generator = FakeGenerator(["Explore", "Experiment", "Exploit"])
    result = E2EPipelineService(
        _resolver(tmp_path),
        generator,
        output_root=tmp_path / "runs",
        min_available_memory_bytes=10**30,
        checkpoint_verifier=_mock_resume6_verifier,
    ).run("CVE-2021-41773")

    assert result["state"] == "FAILED"
    assert result["workflow_source"] == "NOT_GENERATED"
    assert result["resource_preflight"]["status"] == "BLOCKED"
    assert generator.calls == 0


def test_lab_loader_rejects_path_traversal():
    import pytest

    from vuln2action.connectors.labs import load_lab_manifest

    with pytest.raises(ValueError, match="Lab id"):
        load_lab_manifest("..\\outside")


def test_resume6_manifest_preflight_checks_lineage_and_all_declared_files(tmp_path, monkeypatch):
    from vuln2action.pipeline import e2e

    root = tmp_path / "resume6"
    final = root / "final"
    final.mkdir(parents=True)
    declared = {}
    for relative, digest in RESUME6_EXPECTED.items():
        artifact = root / relative
        artifact.parent.mkdir(parents=True, exist_ok=True)
        artifact.write_bytes(b"fixture")
        declared[relative] = {"bytes": artifact.stat().st_size, "sha256": digest}
    for name in ("special_tokens_map.json", "spiece.model", "generation_config.json"):
        (final / name).write_bytes(b"fixture")
    (final / "config.json").write_text(
        json.dumps({"model_type": "t5", "d_model": 768}), encoding="utf-8"
    )
    declared["final/config.json"]["bytes"] = (final / "config.json").stat().st_size
    manifest = {
        "status": "COMPLETE",
        "global_step": 24510,
        "epoch": 30.0,
        "files": declared,
    }
    (root / "checkpoint_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr(
        e2e, "_sha256_file", lambda path: RESUME6_EXPECTED[path.relative_to(root).as_posix()]
    )
    monkeypatch.setattr(
        e2e,
        "checkpoint_provenance",
        lambda path: {"sha256": RESUME6_EXPECTED["final/model.safetensors"]},
    )
    monkeypatch.setattr(e2e, "RESUME6_WEIGHT_SIZE_BYTES", 7)

    result = verify_resume6_checkpoint(final)

    assert result["status"] == "VERIFIED"
    assert result["global_step"] == 24510
    assert (
        result["files"]["final/model.safetensors"]["sha256"]
        == RESUME6_EXPECTED["final/model.safetensors"]
    )


def test_workflow_validation_reports_incomplete_malformed_and_command_review():
    def workflow(raw, phases):
        return Workflow(
            cve_id="CVE-2021-41773",
            provider="t5",
            raw_generation=raw,
            steps=[
                WorkflowStep(
                    id=f"{phase.lower()}-{index}",
                    action=f"{phase} step",
                    detail="run curl on the local test service"
                    if phase == "Exploit"
                    else "inspect",
                )
                for index, phase in enumerate(phases, 1)
            ]
            or [WorkflowStep(id="review", action="Review raw model output", detail="unparsed")],
        )

    incomplete = validate_workflow(workflow("Explore: inspect", ["Explore"]))
    malformed = validate_workflow(workflow("unstructured text", []))
    command_review = validate_workflow(workflow("all phases", ["Explore", "Experiment", "Exploit"]))

    assert incomplete["status"] == "INCOMPLETE"
    assert incomplete["missing_phases"] == ["Experiment", "Exploit"]
    assert malformed["warnings"]
    assert command_review["status"] == "REQUIRES_HUMAN_REVIEW"
    assert command_review["semantic_correctness"] == "NOT_EVALUATED"


def test_exploit_mapping_keeps_direct_and_semantic_candidate_status_distinct():
    workflow = FakeGenerator(["Explore"]).generate(
        type("CVE", (), {"cve_id": "CVE-2021-41773", "lab_id": ""})(), []
    )
    mapper = ExploitMappingService(
        DirectCveMapper.from_records(
            [{"edb_id": "123", "title": "metadata row", "codes": "CVE-2021-41773"}]
        ),
        semantic_index={
            "observed step": [
                {
                    "edb_id": "EDB-456",
                    "edb_title": "similar description",
                    "similarity_score": 0.91,
                    "mapping_method": "word2vec_cosine",
                    "evidence_type": "semantic_similarity",
                }
            ]
        },
    )

    result = mapper.map_workflow(workflow)
    direct = result["direct_cve_mapping"]["matches"][0]
    semantic = result["technique_semantic_mapping"]["techniques"][0]["candidates"][0]

    assert direct["candidate_status"] == "DIRECT_CVE_MATCH"
    assert direct["version_compatibility"] == "UNKNOWN"
    assert direct["verification_status"] == "NOT_VERIFIED"
    assert semantic["candidate_status"] == "SEMANTIC_CANDIDATE"
    assert semantic["verification_status"] == "NOT_VERIFIED"
    assert semantic["match_score"] == 0.91
