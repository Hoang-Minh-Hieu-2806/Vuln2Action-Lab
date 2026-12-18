from __future__ import annotations

import shutil
from pathlib import Path

import pytest

pytest.importorskip("flask")

from gui.saved_inference import (
    SAVED_INFERENCE_CHECKPOINT_SHA256,
    SAVED_INFERENCE_CVE,
    SAVED_INFERENCE_PARSED_SHA256,
    SAVED_INFERENCE_RAW_SHA256,
    SavedInferenceArtifactError,
    load_saved_resume6_inference,
)

ROOT = Path(__file__).resolve().parents[2]
ARTIFACT = ROOT / "artifacts/model-generated/resume6-cve-2021-44228-p3.3"


def test_saved_resume6_artifact_preserves_model_provenance_and_missing_phase() -> None:
    result = load_saved_resume6_inference(ARTIFACT)

    assert result["cve_id"] == SAVED_INFERENCE_CVE
    assert result["inference_metadata"]["workflow_source"] == "MODEL_GENERATED"
    assert result["inference_metadata"]["generation_status"] == "SUCCESS"
    assert result["inference_metadata"]["checkpoint_sha256"] == SAVED_INFERENCE_CHECKPOINT_SHA256
    assert result["run_manifest"]["status"] == "COMPLETE"
    assert result["run_manifest"]["global_step"] == 24510
    assert result["run_manifest"]["epoch"] == 30.0
    assert result["raw_sha256"] == SAVED_INFERENCE_RAW_SHA256
    assert result["raw_generation"] == (ARTIFACT / "raw_generation.txt").read_text(encoding="utf-8")
    assert result["parsed_sha256"] == SAVED_INFERENCE_PARSED_SHA256
    assert result["parsed_workflow"]["status"] == "STRUCTURALLY_PARSED"
    assert result["parsed_workflow"]["present_phases"] == ["Explore", "Experiment"]
    assert result["parsed_workflow"]["missing_phases"] == ["Exploit"]
    assert [step["phase"] for step in result["parsed_workflow"]["steps"]] == [
        "Explore",
        "Experiment",
    ]
    assert len(result["tokenizer_tests"]) == 6


def test_saved_resume6_loader_rejects_raw_output_hash_mismatch(tmp_path: Path) -> None:
    copied = tmp_path / "artifact"
    shutil.copytree(ARTIFACT, copied)
    raw = copied / "raw_generation.txt"
    raw.write_text(raw.read_text(encoding="utf-8") + " changed", encoding="utf-8")

    with pytest.raises(
        SavedInferenceArtifactError, match="Artifact hash mismatch: raw_generation.txt"
    ):
        load_saved_resume6_inference(copied)
