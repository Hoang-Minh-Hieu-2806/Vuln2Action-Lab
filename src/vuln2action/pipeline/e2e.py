"""Local-only E2E orchestration through review/approval; never starts a lab."""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vuln2action.connectors import load_lab_manifest
from vuln2action.connectors.cve_resolution import CveResolver
from vuln2action.domain import Workflow
from vuln2action.evidence.lab_readiness import write_readiness_bundle
from vuln2action.generation.base import GenerationProvider
from vuln2action.generation.resources import available_memory_bytes
from vuln2action.generation.t5 import checkpoint_provenance
from vuln2action.generation.workflow_validation import validate_workflow
from vuln2action.mapping.exploitdb_service import ExploitMappingService
from vuln2action.pipeline.action_review import ReviewStore, expected_request
from vuln2action.pipeline.analyze import analyze_cve
from vuln2action.pipeline.review import _write_new_json
from vuln2action.reproduction.action_adapter import (
    REGISTRY_VERSION,
    ActionRequest,
    canonical_hash,
    propose_action,
)
from vuln2action.reproduction.lab_preflight import inspect_lab_preflight
from vuln2action.utils.filesystem import repo_path

RESUME6_EXPECTED = {
    "training_config.json": "9014e24422ef9b45e1f6e0db9ecea6641863975f88f14e0a5a8a346269753355",
    "final/model.safetensors": "cc0619fed09cbb8b00c3f692af1d0cecd3bf7a07c46041222233682b9305dab9",
    "final/config.json": "6d1e6b5e18e81fe67a7553fe646fdd421e734b7cb3263c68cb6f27db3761ee5e",
    "final/tokenizer.json": "681ea40876d5ffe83d0f158f123980f10439d9062b0febedf8bcc3e94a16ec0a",
    "final/tokenizer_config.json": "2632d1edd2266f6ca61b44dd2a5b74492fa009b9c793a294a80b724aef34ba3b",
}
RESUME6_WEIGHT_SIZE_BYTES = 891644712


def inspect_action_readiness(
    run_dir: Path,
    workflow: Workflow,
    *,
    reviewer: str = "local-owner",
    preflight: dict | None = None,
    export: bool = False,
) -> dict:
    """Resume the static pipeline from disk without generation or dispatch.

    Preflight injection is for offline tests; API callers always inspect current
    checked-in lab configuration, rather than trusting a saved green snapshot.
    """
    store = ReviewStore(run_dir, reviewer)
    proposals = []
    if store.root.is_symlink():
        raise ValueError("Unsafe review storage")
    if store.root.exists():
        for directory in sorted(store.root.iterdir()):
            if not directory.is_dir():
                raise ValueError("REVIEW_INTEGRITY_FAILURE")
            history = store.history(directory.name)
            original = ActionRequest.model_validate(history[0]["request"])
            current = original.model_copy(
                update={
                    "run_id": run_dir.name,
                    "workflow_sha256": canonical_hash(workflow.model_dump(mode="json")),
                    "registry_version": REGISTRY_VERSION,
                }
            )
            validation = store.validate(directory.name, current)
            proposal = propose_action(workflow, current)
            if validation["status"] == "APPROVED" and proposal["status"] != "ACTION_PROPOSED":
                latest = store.history(directory.name)[-1]
                store.decide(
                    directory.name,
                    reviewer=reviewer,
                    decision="INVALIDATED",
                    reason=proposal["status"],
                    expected_event_hash=latest["integrity_sha256"],
                )
                validation = store.validate(directory.name, current)
            proposals.append(
                {
                    "proposal_id": directory.name,
                    "history": store.history(directory.name),
                    "validation": validation,
                    "adapter_approval": validation["status"],
                }
            )
    current_preflight = (
        preflight if preflight is not None else inspect_lab_preflight(workflow.lab_id or "")
    )
    image_blocked = current_preflight.get("image_lock", {}).get("status") != "IMAGE_LOCK_VALID"
    # A newly proposed replacement needs a fresh decision; old evidence remains.
    latest_by_action = {}
    for proposal in sorted(
        proposals, key=lambda p: (p["history"][0]["created_at"], p["proposal_id"])
    ):
        request = proposal["history"][0]["request"]
        key = (
            request["step_id"],
            request["action_id"],
            canonical_hash(request["parameters"]),
            request["lab_id"],
        )
        previous = latest_by_action.get(key)
        if previous is not None:
            previous["superseded_by"] = proposal["proposal_id"]
        latest_by_action[key] = proposal
    active = list(latest_by_action.values())
    review_blocked = not active or any(p["validation"]["status"] != "APPROVED" for p in active)
    if image_blocked and review_blocked:
        readiness = "BLOCKED_BOTH"
    elif image_blocked:
        readiness = "BLOCKED_IMAGE_IDENTITY"
    elif review_blocked:
        readiness = "BLOCKED_ACTION_REVIEW"
    elif current_preflight.get("blockers") or current_preflight.get("status") not in {
        "LAB_ADAPTER_NOT_READY",
        "LAB_PREFLIGHT_PASSED",
    }:
        readiness = "BLOCKED_STATIC_PREFLIGHT"
    else:
        readiness = "STATIC_READINESS_COMPLETE"
    result = {
        "run_id": run_dir.name,
        "evaluated_at": datetime.now(UTC).isoformat(),
        "proposals": proposals,
        "readiness": readiness,
        "lab_preflight": current_preflight,
        "execution_status": "EXECUTION_NOT_IMPLEMENTED",
        "lab_execution": "NOT_RUN",
        "reproduction_verdict": "NOT_RUN",
    }
    if export:
        evidence = {
            **result,
            "review_evidence": [store.export(p["proposal_id"]) for p in proposals],
        }
        path = _write_new_json(run_dir / "action_review_evidence", evidence)
        result["review_evidence_file"] = path.name
    return result


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def verify_resume6_checkpoint(checkpoint: str | Path) -> dict[str, Any]:
    """Verify the recovered Resume6 bundle by exact hashes before model loading."""
    directory = Path(checkpoint).resolve(strict=True)
    if directory.is_file():
        directory = directory.parent
    manifest_path = directory.parent / "checkpoint_manifest.json"
    if not manifest_path.is_file():
        manifest_path = directory / "checkpoint_manifest.json"
    if manifest_path.is_symlink():
        raise ValueError("Resume6 checkpoint manifest must not be a symlink.")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if (
        manifest.get("status") != "COMPLETE"
        or manifest.get("global_step") != 24510
        or float(manifest.get("epoch", -1)) != 30.0
    ):
        raise ValueError(
            "Checkpoint manifest does not identify the expected completed Resume6 run."
        )
    declared = manifest.get("files")
    if not isinstance(declared, dict):
        raise TypeError("Resume6 manifest has no file hash map.")
    verified: dict[str, dict[str, Any]] = {}
    for relative, expected_hash in RESUME6_EXPECTED.items():
        item = declared.get(relative)
        artifact = manifest_path.parent / Path(relative)
        if (
            not isinstance(item, dict)
            or artifact.is_symlink()
            or not artifact.is_file()
            or not artifact.resolve().is_relative_to(manifest_path.parent.resolve())
        ):
            raise ValueError(f"Resume6 artifact is missing: {relative}")
        actual_hash = (
            checkpoint_provenance(directory)["sha256"]
            if relative == "final/model.safetensors"
            else _sha256_file(artifact)
        )
        if actual_hash != expected_hash or item.get("sha256") != expected_hash:
            raise ValueError(f"Resume6 SHA-256 mismatch: {relative}")
        if artifact.stat().st_size != item.get("bytes"):
            raise ValueError(f"Resume6 byte size mismatch: {relative}")
        verified[relative] = {
            "sha256": actual_hash,
            "size_bytes": artifact.stat().st_size,
        }
    config = json.loads((directory / "config.json").read_text(encoding="utf-8"))
    if config.get("model_type") != "t5" or config.get("d_model") != 768:
        raise ValueError("Checkpoint config is not the expected T5-base architecture.")
    required_tokenizer_assets = (
        "tokenizer.json",
        "tokenizer_config.json",
        "special_tokens_map.json",
        "spiece.model",
    )
    missing = [
        name
        for name in required_tokenizer_assets
        if (directory / name).is_symlink() or not (directory / name).is_file()
    ]
    if missing:
        raise ValueError(f"Resume6 tokenizer assets are missing: {', '.join(missing)}")
    weights = verified["final/model.safetensors"]
    if weights["size_bytes"] != RESUME6_WEIGHT_SIZE_BYTES:
        raise ValueError("Resume6 weight size does not match the recovered artifact record.")
    return {
        "status": "VERIFIED",
        "model_type": "t5",
        "d_model": 768,
        "global_step": 24510,
        "epoch": 30.0,
        "manifest": str(manifest_path),
        "files": verified,
    }


class E2EPipelineService:
    """Resolve local CVE data, generate once, validate, map, and request review.

    This service deliberately does not prepare or execute Docker. Its terminal
    state is ``AWAITING_APPROVAL`` or ``INCONCLUSIVE``.
    """

    def __init__(
        self,
        resolver: CveResolver,
        generator: GenerationProvider,
        *,
        mapping: ExploitMappingService | None = None,
        output_root: str | Path | None = None,
        top_k: int = 3,
        backend: str = "semantic",
        min_available_memory_bytes: int = 4 * 1024**3,
        checkpoint_verifier: Callable[[str | Path], dict[str, Any]] | None = None,
    ) -> None:
        self.resolver = resolver
        self.generator = generator
        self.mapping = mapping or ExploitMappingService()
        self.output_root = Path(output_root) if output_root else repo_path("artifacts", "e2e_runs")
        self.top_k = top_k
        self.backend = backend
        self.min_available_memory_bytes = min_available_memory_bytes
        self.checkpoint_verifier = checkpoint_verifier or verify_resume6_checkpoint

    def run(self, cve_id: str, *, lab_id: str = "") -> dict[str, Any]:
        run_id = f"{datetime.now(UTC):%Y%m%dT%H%M%S}-{uuid.uuid4().hex[:12]}"
        run_dir = self.output_root / run_id
        run_dir.mkdir(parents=True, exist_ok=False)
        created_at = datetime.now(UTC).isoformat()
        stages: list[dict[str, Any]] = []
        payload: dict[str, Any] = {
            "run_id": run_id,
            "created_at": created_at,
            "cve_id": cve_id.strip().upper(),
            "workflow_source": "NOT_GENERATED",
            "lab_execution": "NOT_RUN",
            "state": "CREATED",
        }
        if self.generator.name != "t5":
            payload.update(
                state="FAILED",
                error="The E2E pipeline requires the T5 provider; reference/rule providers are not accepted.",
            )
            return self._save(run_dir, payload, stages)
        generator_settings = getattr(self.generator, "settings", None)
        if getattr(generator_settings, "allow_download", False):
            payload.update(
                state="FAILED",
                error="E2E T5 runs require local-only checkpoint loading; model downloads are disabled.",
            )
            return self._save(run_dir, payload, stages)
        phase_started = time.perf_counter()
        resolution = self.resolver.resolve(cve_id)
        stages.append(
            {
                "name": "cve_resolution",
                **resolution.model_dump(),
                "duration_seconds": time.perf_counter() - phase_started,
            }
        )
        if resolution.status != "RESOLVED_LOCAL" or resolution.cve is None:
            payload.update(state="FAILED", error=resolution.message or resolution.status)
            return self._save(run_dir, payload, stages)
        if resolution.provider in {"local_sample_fixture", "NVD API 2.0"}:
            payload.update(
                state="FAILED",
                error="E2E real-data runs require a local non-fixture CVE record.",
            )
            return self._save(run_dir, payload, stages)
        payload["resolution"] = resolution.model_dump()
        payload["cve"] = resolution.cve.model_dump(mode="json")

        checkpoint_path = getattr(self.generator, "checkpoint", None)
        if not checkpoint_path:
            payload.update(
                state="FAILED",
                error="An explicit local Resume6 checkpoint path is required for E2E generation.",
            )
            stages.append({"name": "checkpoint_preflight", "status": "BLOCKED"})
            return self._save(run_dir, payload, stages)
        try:
            phase_started = time.perf_counter()
            checkpoint = self.checkpoint_verifier(checkpoint_path)
        except (OSError, TypeError, ValueError, json.JSONDecodeError) as exc:
            stages.append(
                {
                    "name": "checkpoint_preflight",
                    "status": "BLOCKED",
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                }
            )
            payload.update(
                state="FAILED",
                error="Resume6 checkpoint integrity preflight failed.",
                checkpoint_error=str(exc),
            )
            return self._save(run_dir, payload, stages)
        payload["checkpoint_manifest"] = checkpoint
        checkpoint_files = checkpoint.get("files") if isinstance(checkpoint, dict) else None
        weight_record = (
            checkpoint_files.get("final/model.safetensors")
            if isinstance(checkpoint_files, dict)
            else None
        )
        if (
            not isinstance(checkpoint, dict)
            or checkpoint.get("status") != "VERIFIED"
            or not isinstance(weight_record, dict)
            or weight_record.get("sha256") != RESUME6_EXPECTED["final/model.safetensors"]
        ):
            payload.update(
                state="FAILED",
                error="Checkpoint verifier did not return the exact expected Resume6 identity.",
            )
            stages.append({"name": "checkpoint_preflight", "status": "BLOCKED"})
            return self._save(run_dir, payload, stages)
        expected_weights = weight_record["sha256"]
        stages.append(
            {
                "name": "checkpoint_preflight",
                "status": "PASSED",
                **checkpoint,
                "duration_seconds": time.perf_counter() - phase_started,
            }
        )

        if self.generator.name == "t5":
            available = available_memory_bytes()
            if available is None or available < self.min_available_memory_bytes:
                stages.append(
                    {
                        "name": "resource_preflight",
                        "status": "BLOCKED",
                        "available_memory_bytes": available,
                        "required_memory_bytes": self.min_available_memory_bytes,
                    }
                )
                payload.update(
                    state="FAILED",
                    error="T5 generation blocked by unavailable or insufficient RAM preflight.",
                    resource_preflight=stages[-1],
                )
                return self._save(run_dir, payload, stages)
            stages.append(
                {
                    "name": "resource_preflight",
                    "status": "PASSED",
                    "available_memory_bytes": available,
                    "required_memory_bytes": self.min_available_memory_bytes,
                }
            )

        cve = resolution.cve.model_copy(update={"lab_id": lab_id}) if lab_id else resolution.cve
        try:
            phase_started = time.perf_counter()
            outcome = analyze_cve(
                cve,
                provider=self.generator.name,
                top_k=self.top_k,
                backend=self.backend,
                capec_method="",
                generator_override=self.generator,
            )
        except Exception as exc:  # noqa: BLE001 - preserve failures from optional ML runtimes.
            stages.append(
                {
                    "name": "workflow_generation",
                    "status": "GENERATION_FAILED",
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                }
            )
            payload.update(
                state="FAILED",
                generation_status="GENERATION_FAILED",
                error_type=type(exc).__name__,
                error=str(exc),
                resolution=resolution.model_dump(),
                cve=cve.model_dump(mode="json"),
            )
            return self._save(run_dir, payload, stages)
        workflow: Workflow = outcome.workflow
        if (
            outcome.provider != "t5"
            or workflow.raw_generation is None
            or workflow.generation_metadata.get("workflow_source") != "MODEL_GENERATED"
        ):
            payload.update(
                state="FAILED",
                error="The T5 provider did not return an explicitly model-generated raw result.",
                resolution=resolution.model_dump(),
                cve=cve.model_dump(mode="json"),
                generation_status="GENERATION_FAILED",
            )
            stages.append({"name": "workflow_generation", "status": "GENERATION_FAILED"})
            return self._save(run_dir, payload, stages)
        payload["workflow_source"] = "MODEL_GENERATED"
        if (
            workflow.checkpoint_sha256 != expected_weights
            or workflow.checkpoint_provenance_status != "HASHED"
        ):
            payload.update(
                state="FAILED",
                generation_status="SUCCEEDED",
                error="Raw T5 output was generated, but its loaded checkpoint identity did not match the verified Resume6 manifest.",
                cve=resolution.cve.model_dump(mode="json"),
                resolution=resolution.model_dump(),
                workflow=workflow.model_dump(mode="json"),
            )
            stages.append(
                {
                    "name": "checkpoint_identity_after_generation",
                    "status": "MISMATCH",
                    "expected_sha256": expected_weights,
                    "actual_sha256": workflow.checkpoint_sha256,
                }
            )
            return self._save(run_dir, payload, stages)
        stages.append(
            {
                "name": "workflow_generation",
                "status": workflow.generation_metadata.get("generation_status", "SUCCEEDED"),
                "workflow_source": "MODEL_GENERATED",
                "provider": outcome.provider,
                "checkpoint_id": workflow.checkpoint_id,
                "checkpoint_sha256": workflow.checkpoint_sha256,
                "duration_seconds": time.perf_counter() - phase_started,
            }
        )
        phase_started = time.perf_counter()
        validation = validate_workflow(workflow)
        stages.append({"name": "workflow_validation", **validation})
        stages[-1]["duration_seconds"] = time.perf_counter() - phase_started
        phase_started = time.perf_counter()
        mapping = self.mapping.map_workflow(workflow)
        stages.append(
            {
                "name": "exploit_mapping",
                "status": "COMPLETED",
                "result": mapping,
                "duration_seconds": time.perf_counter() - phase_started,
            }
        )

        lab: dict[str, Any] | None = None
        lab_preflight: dict[str, Any] | None = None
        lab_error = ""
        lab_status = "NOT_CONFIGURED"
        phase_started = time.perf_counter()
        if lab_id:
            try:
                manifest = load_lab_manifest(lab_id)
                if manifest.vulnerability_id != cve.cve_id:
                    raise ValueError(
                        f"Lab {lab_id!r} is for {manifest.vulnerability_id}, not {cve.cve_id}."
                    )
                lab = manifest.model_dump(mode="json")
                lab_preflight = inspect_lab_preflight(lab_id)
                if lab_preflight["status"] != "LAB_PREFLIGHT_PASSED":
                    lab_status = lab_preflight["status"]
                    lab_error = "; ".join(lab_preflight.get("blockers", []))
                elif validation["status"] == "STRUCTURALLY_VALID":
                    lab_status = "AWAITING_REVIEW"
                    lab_error = "Mapping review and a fixed action adapter are required; no plan was created."
                else:
                    lab_status = "BLOCKED_INCOMPLETE_OR_REVIEW_REQUIRED"
                    lab_error = (
                        "Incomplete or review-required workflow cannot be planned for execution."
                    )
            except (FileNotFoundError, OSError, ValueError) as exc:
                lab_error = str(exc)
                lab_status = "LAB_CONFIGURATION_ERROR"

        state = (
            "AWAITING_MAPPING_REVIEW"
            if lab is not None and validation["status"] == "STRUCTURALLY_VALID"
            else "INCONCLUSIVE"
        )
        stages.append(
            {
                "name": "lab",
                "status": lab_status,
                "lab_id": lab_id or None,
                "preflight": lab_preflight,
                "error": lab_error,
                "approved_adapters": [],
                "execution": "NOT_RUN",
                "duration_seconds": time.perf_counter() - phase_started,
            }
        )
        payload.update(
            state=state,
            generation_status=workflow.generation_metadata.get("generation_status", "SUCCEEDED"),
            cve=resolution.cve.model_dump(mode="json"),
            resolution=resolution.model_dump(),
            workflow=workflow.model_dump(mode="json"),
            workflow_validation=validation,
            exploit_mapping=mapping,
            lab=lab,
            lab_preflight=lab_preflight,
            execution_plan=None,
            lab_error=lab_error,
            semantic_correctness="NOT_EVALUATED",
            reproduction_verdict="NOT_RUN",
        )
        return self._save(run_dir, payload, stages)

    @staticmethod
    def _save(
        run_dir: Path, payload: dict[str, Any], stages: list[dict[str, Any]]
    ) -> dict[str, Any]:
        payload["execution_status"] = "EXECUTION_NOT_IMPLEMENTED"
        if payload.get("lab_preflight"):
            write_readiness_bundle(run_dir, payload["lab_preflight"])
            if payload.get("workflow"):
                workflow = Workflow.model_validate(payload["workflow"])
                if workflow.steps:
                    request = expected_request(run_dir.name, workflow)
                    if propose_action(workflow, request)["status"] == "ACTION_PROPOSED":
                        ReviewStore(run_dir).create(workflow, request)
                payload["action_review"] = inspect_action_readiness(
                    run_dir,
                    workflow,
                    preflight=payload["lab_preflight"],
                    export=True,
                )
        payload["stages"] = stages
        artifacts: dict[str, bytes] = {
            "run_metadata.json": json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
            + b"\n",
            "execution_log.jsonl": b"".join(
                json.dumps(stage, ensure_ascii=False).encode("utf-8") + b"\n" for stage in stages
            ),
        }
        final_report = {
            "run_id": payload["run_id"],
            "cve_id": payload.get("cve_id"),
            "state": payload.get("state"),
            "workflow_source": payload.get("workflow_source"),
            "generation_status": payload.get("generation_status")
            or (payload.get("workflow") or {})
            .get("generation_metadata", {})
            .get("generation_status"),
            "workflow_validation": payload.get("workflow_validation"),
            "exploit_mapping": payload.get("exploit_mapping"),
            "lab_status": stages[-1].get("status") if stages else "NOT_REACHED",
            "lab_execution": "NOT_RUN",
            "execution_status": "EXECUTION_NOT_IMPLEMENTED",
            "action_review": payload.get("action_review"),
            "reproduction_verdict": payload.get("reproduction_verdict", "NOT_RUN"),
            "limitations": [
                "Semantic correctness and CVE relevance are not evaluated.",
                "Model-generated text is never executed directly.",
                "No lab command was run by this pipeline stage.",
            ],
            "error": payload.get("error"),
        }
        artifacts["final_report.json"] = (
            json.dumps(final_report, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
        )
        resolution = payload.get("resolution")
        if isinstance(resolution, dict) and resolution.get("cve") is not None:
            artifacts["input_cve.json"] = (
                json.dumps(resolution["cve"], indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
            )
        workflow = payload.get("workflow")
        if isinstance(workflow, dict):
            raw = workflow.get("raw_generation")
            if isinstance(raw, str):
                artifacts["model_output.txt"] = raw.encode("utf-8")
            artifacts["workflow.json"] = (
                json.dumps(workflow, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
            )
            for name, key in (
                ("workflow_validation.json", "workflow_validation"),
                ("exploit_candidates.json", "exploit_mapping"),
                ("lab_metadata.json", "lab"),
                ("lab_preflight.json", "lab_preflight"),
            ):
                if key in payload and payload[key] is not None:
                    artifacts[name] = (
                        json.dumps(payload[key], indent=2, ensure_ascii=False).encode("utf-8")
                        + b"\n"
                    )
        for name, content in artifacts.items():
            (run_dir / name).write_bytes(content)
        manifest = {
            "run_id": payload["run_id"],
            "files": {
                name: {"sha256": _sha256(content), "size_bytes": len(content)}
                for name, content in sorted(artifacts.items())
            },
            "lab_execution": "NOT_RUN",
        }
        _write_json(run_dir / "evidence_manifest.json", manifest)
        payload["evidence_dir"] = str(run_dir.resolve())
        payload["evidence_manifest"] = manifest
        return payload
