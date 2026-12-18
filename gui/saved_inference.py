"""Integrity-checked loader for the saved Resume6 Kaggle inference artifact."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath
from typing import Any

SAVED_INFERENCE_CVE = "CVE-2021-44228"
SAVED_INFERENCE_KAGGLE_URL = (
    "https://www.kaggle.com/code/ttalgies/vuln2action-resume6-t5-base-inference-p3-1/versions/3"
)
SAVED_INFERENCE_RAW_SHA256 = "14d5fac215c8786dc6075aca735585260352ef8db36c1e5cf2e7eb04f95191b6"
SAVED_INFERENCE_PARSED_SHA256 = "1c8d1b343269593b11b9b2e7dd800b54db7db9c4b6f4829473998e0a0aba4c6b"
SAVED_INFERENCE_ZIP_SHA256 = "bae85d07a0e1901654c2fe66ba9bc28a9f3fcf3c45d4ae82ac3e2a8a4a9ccd59"
SAVED_INFERENCE_CHECKPOINT_SHA256 = (
    "cc0619fed09cbb8b00c3f692af1d0cecd3bf7a07c46041222233682b9305dab9"
)


class SavedInferenceArtifactError(ValueError):
    """Raised when a saved inference bundle is incomplete or fails integrity checks."""


def _sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _read_json(root: Path, relative_path: str) -> dict[str, Any] | list[Any]:
    path = root / relative_path
    if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root):
        raise SavedInferenceArtifactError(
            f"Required artifact is missing or unsafe: {relative_path}"
        )
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise SavedInferenceArtifactError(f"Invalid JSON artifact: {relative_path}") from exc


def _load_checksums(root: Path) -> dict[str, str]:
    path = root / "SHA256SUMS.txt"
    if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root):
        raise SavedInferenceArtifactError("SHA256SUMS.txt is missing or unsafe")
    checksums: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            digest, name = line.split("  ", 1)
        except ValueError as exc:
            raise SavedInferenceArtifactError("Malformed SHA256SUMS.txt entry") from exc
        relative = PurePosixPath(name)
        if (
            len(digest) != 64
            or any(char not in "0123456789abcdef" for char in digest)
            or relative.is_absolute()
            or "\\" in name
            or any(part in {"", ".", ".."} for part in relative.parts)
            or name in checksums
        ):
            raise SavedInferenceArtifactError("Unsafe or duplicate SHA256SUMS.txt entry")
        artifact = root.joinpath(*relative.parts)
        if (
            artifact.is_symlink()
            or not artifact.is_file()
            or not artifact.resolve().is_relative_to(root)
        ):
            raise SavedInferenceArtifactError(f"Checksummed artifact is missing or unsafe: {name}")
        if _sha256(artifact) != digest:
            raise SavedInferenceArtifactError(f"Artifact hash mismatch: {name}")
        checksums[name] = digest
    return checksums


def load_saved_resume6_inference(root: str | Path) -> dict[str, Any]:
    """Load the authentic saved result without generating or repairing workflow steps."""
    try:
        artifact_root = Path(root).resolve(strict=True)
    except OSError as exc:
        raise SavedInferenceArtifactError(
            "Saved inference artifact directory is unavailable"
        ) from exc
    if not artifact_root.is_dir():
        raise SavedInferenceArtifactError("Saved inference artifact path is not a directory")

    checksums = _load_checksums(artifact_root)
    required = {
        "artifact_manifest.json",
        "dependency-install.log",
        "evaluations/tokenizer_tests.json",
        "execution_log.txt",
        "inference_metadata.json",
        "input_cve.json",
        "parsed_workflow.json",
        "provenance/checkpoint_manifest.json",
        "provenance/environment.json",
        "provenance/generation_config.json",
        "provenance/model_load.json",
        "provenance/tokenizer.json",
        "raw_generation.txt",
    }
    if not required.issubset(checksums):
        raise SavedInferenceArtifactError("Saved inference bundle is incomplete")
    if (
        checksums["raw_generation.txt"] != SAVED_INFERENCE_RAW_SHA256
        or checksums["parsed_workflow.json"] != SAVED_INFERENCE_PARSED_SHA256
    ):
        raise SavedInferenceArtifactError(
            "Raw or parsed output does not match the approved inference artifact"
        )

    inference = _read_json(artifact_root, "inference_metadata.json")
    parsed = _read_json(artifact_root, "parsed_workflow.json")
    inputs = _read_json(artifact_root, "input_cve.json")
    manifest = _read_json(artifact_root, "artifact_manifest.json")
    run_manifest = _read_json(artifact_root, "provenance/checkpoint_manifest.json")
    environment = _read_json(artifact_root, "provenance/environment.json")
    model = _read_json(artifact_root, "provenance/model_load.json")
    tokenizer = _read_json(artifact_root, "provenance/tokenizer.json")
    tokenizer_tests = _read_json(artifact_root, "evaluations/tokenizer_tests.json")
    generation = _read_json(artifact_root, "provenance/generation_config.json")

    if not all(
        isinstance(item, dict)
        for item in (
            inference,
            parsed,
            manifest,
            run_manifest,
            environment,
            model,
            tokenizer,
            tokenizer_tests,
            generation,
        )
    ):
        raise SavedInferenceArtifactError("Saved inference metadata has an unexpected structure")
    manifest_hashes = manifest.get("artifact_hashes", {})
    if not isinstance(manifest_hashes, dict):
        raise SavedInferenceArtifactError("Artifact hash manifest has an unexpected structure")
    for name, item in manifest_hashes.items():
        if (
            not isinstance(item, dict)
            or checksums.get(name) != item.get("sha256")
            or not (artifact_root / name).is_file()
            or (artifact_root / name).stat().st_size != item.get("size_bytes")
        ):
            raise SavedInferenceArtifactError(f"Artifact manifest mismatch: {name}")
    if not isinstance(inputs, list) or len(inputs) != 1 or not isinstance(inputs[0], dict):
        raise SavedInferenceArtifactError("Saved CVE input record is invalid")
    input_record = inputs[0]
    if (
        input_record.get("cve_id") != SAVED_INFERENCE_CVE
        or input_record.get("description_sha256")
        != "e7461d0e2a07a71142476dcff67cce27b8d65e450cb81dc1b8fbaca1fa89cec3"
        or inference.get("input_sha256") != input_record.get("description_sha256")
    ):
        raise SavedInferenceArtifactError("CVE input provenance does not match the saved inference")
    if (
        inference.get("generation_status") != "SUCCESS"
        or inference.get("workflow_source") != "MODEL_GENERATED"
        or inference.get("checkpoint_sha256") != SAVED_INFERENCE_CHECKPOINT_SHA256
        or inference.get("raw_output_sha256") != SAVED_INFERENCE_RAW_SHA256
        or manifest.get("workflow_source") != "MODEL_GENERATED"
        or manifest.get("checkpoint_sha256") != SAVED_INFERENCE_CHECKPOINT_SHA256
        or manifest.get("input_description_sha256")
        != "e7461d0e2a07a71142476dcff67cce27b8d65e450cb81dc1b8fbaca1fa89cec3"
    ):
        raise SavedInferenceArtifactError(
            "Saved result is not the expected model-generated inference"
        )
    if (
        run_manifest.get("model_identifier") != "Vuln2Action Stage1 Resume6 T5-base"
        or run_manifest.get("run_manifest", {}).get("status") != "COMPLETE"
        or run_manifest.get("run_manifest", {}).get("global_step") != 24510
        or float(run_manifest.get("run_manifest", {}).get("epoch", -1)) != 30.0
    ):
        raise SavedInferenceArtifactError(
            "Resume6 checkpoint provenance does not match the expected run"
        )
    if (
        model.get("status") != "MODEL_LOAD_SUCCESS"
        or model.get("class") != "T5ForConditionalGeneration"
        or model.get("parameters") != 222903552
        or model.get("device") != "cuda:0"
    ):
        raise SavedInferenceArtifactError(
            "Saved model-load provenance is incomplete or inconsistent"
        )
    if (
        environment.get("gpu_name_after") != "Tesla T4"
        or environment.get("torch_unchanged") is not True
    ):
        raise SavedInferenceArtifactError("Saved runtime provenance is incomplete or inconsistent")
    if (
        tokenizer.get("is_fast") is not True
        or tokenizer_tests.get("status") != "TOKENIZER_TESTS_PASSED"
    ):
        raise SavedInferenceArtifactError("Saved tokenizer verification did not pass")
    comparisons = tokenizer_tests.get("comparisons", [])
    if len(comparisons) != 6 or any(
        item.get("ids_equal") is not True
        or item.get("attention_mask_equal") is not True
        or item.get("decode_equal_without_cleanup") is not True
        for item in comparisons
    ):
        raise SavedInferenceArtifactError("Saved tokenizer comparison evidence is incomplete")

    expected_phases = ["Explore", "Experiment"]
    if (
        parsed.get("workflow_source") != "MODEL_GENERATED"
        or parsed.get("cve_id") != SAVED_INFERENCE_CVE
        or parsed.get("status") != "STRUCTURALLY_PARSED"
        or parsed.get("present_phases") != expected_phases
        or parsed.get("missing_phases") != ["Exploit"]
        or [step.get("phase") for step in parsed.get("steps", [])] != expected_phases
    ):
        raise SavedInferenceArtifactError(
            "Parsed workflow differs from the known incomplete model output"
        )
    if (
        generation.get("max_new_tokens") != 256
        or generation.get("num_beams") != 4
        or generation.get("do_sample") is not False
        or generation.get("input_max_length") != 512
    ):
        raise SavedInferenceArtifactError(
            "Saved generation settings do not match the inference record"
        )

    raw_output = (artifact_root / "raw_generation.txt").read_text(encoding="utf-8")
    bundle_path = artifact_root / "resume6-inference-result.zip"
    if bundle_path.is_symlink() or not bundle_path.is_file():
        raise SavedInferenceArtifactError("Kaggle output ZIP is missing or unsafe")
    bundle_sha256 = _sha256(bundle_path)
    if bundle_sha256 != SAVED_INFERENCE_ZIP_SHA256:
        raise SavedInferenceArtifactError("Saved source ZIP hash does not match the Kaggle output")

    return {
        "cve_id": SAVED_INFERENCE_CVE,
        "description": input_record["description"],
        "source_url": input_record["source_url"],
        "raw_generation": raw_output,
        "parsed_workflow": parsed,
        "inference_metadata": inference,
        "run_manifest": run_manifest["run_manifest"],
        "model": model,
        "environment": environment,
        "tokenizer": tokenizer,
        "tokenizer_tests": comparisons,
        "generation_config": generation,
        "hashes": checksums,
        "raw_sha256": checksums["raw_generation.txt"],
        "parsed_sha256": checksums["parsed_workflow.json"],
        "bundle_sha256": bundle_sha256,
        "source_zip_expected_sha256": SAVED_INFERENCE_ZIP_SHA256,
        "source_path": str(artifact_root),
        "kaggle_url": SAVED_INFERENCE_KAGGLE_URL,
    }
