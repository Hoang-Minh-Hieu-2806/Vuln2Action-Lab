"""Local Flask GUI for CVE -> CAPEC -> execution flow inspection.

The GUI is read-only: it loads local dataset tables, runs lexical/semantic
selection, and displays CAPEC/ExploitDB metadata and descriptions. Raw PoC
snippets are never rendered in HTML and no exploit code is executed. The
default mode is reference-only; T5 generation runs only when explicitly
configured (an injected generator, ``--checkpoint`` or ``$V2A_GUI_CHECKPOINT``).
Bind it to 127.0.0.1 only.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_ROOT = Path(__file__).resolve().parents[1]
for _entry in (_ROOT, _ROOT / "src"):
    if str(_entry) not in sys.path:
        sys.path.insert(0, str(_entry))

# Kept as a name for compatibility with existing configuration/tests only.
# It is never used to auto-enable T5 generation; see create_app().
DEFAULT_T5_CHECKPOINT = (
    _ROOT
    / "data"
    / "external"
    / "stage1_ttalgies"
    / "t5_stage1_paper_target_fp32"
    / "checkpoint-3465"
)

BENCHMARK_CVE_EXAMPLES = (
    "CVE-2021-44228",
    "CVE-2017-5638",
    "CVE-2014-6271",
    "CVE-2022-22965",
)

DEFAULT_DEMO_BENCHMARK = _ROOT / "evaluation" / "datasets" / "demo_t8_test.json"


def _validated_http_url(value: object) -> str | None:
    """Return only absolute HTTP(S) URLs safe to expose as GUI links."""
    if not isinstance(value, str) or not value or value != value.strip():
        return None
    if "\\" in value or any(
        char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F for char in value
    ):
        return None
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        return None
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not parsed.netloc
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or "%" in parsed.netloc
        or parsed.netloc.endswith(":")
    ):
        return None
    if port is not None and not 1 <= port <= 65535:
        return None
    try:
        ascii_hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if ":" in hostname:
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            return None
    else:
        domain = ascii_hostname.removesuffix(".")
        labels = domain.split(".")
        if len(ascii_hostname) > 253 or any(
            not label
            or len(label) > 63
            or not label[0].isalnum()
            or not label[-1].isalnum()
            or any(not (char.isalnum() or char == "-") for char in label)
            for label in labels
        ):
            return None
    return value


def _load_benchmark_examples(path: Path, limit: int = 4) -> list[str]:
    """Return real CVE ids from the local retrieval benchmark; never fake samples."""
    if not path.is_file():
        return []
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return []
    cases = payload.get("cases") if isinstance(payload, dict) else None
    if not isinstance(cases, list):
        return []
    ids = {str(case.get("cve_id", "")).strip().upper() for case in cases if isinstance(case, dict)}
    ordered = [cve_id for cve_id in BENCHMARK_CVE_EXAMPLES if cve_id in ids]
    if not ordered:
        ordered = sorted(cve_id for cve_id in ids if cve_id.startswith("CVE-"))
    return ordered[:limit]


def _load_case_ids_in_order(path: Path, limit: int = 4) -> list[str]:
    """Return demo CVE ids in file order without inventing entries."""
    if not path.is_file():
        return []
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return []
    cases = payload.get("cases") if isinstance(payload, dict) else None
    if not isinstance(cases, list):
        return []
    ids: list[str] = []
    for case in cases:
        if not isinstance(case, dict):
            continue
        cve_id = str(case.get("cve_id", "")).strip().upper()
        if cve_id.startswith("CVE-") and cve_id not in ids:
            ids.append(cve_id)
    return ids[:limit]


def _load_local_benchmark_case(path: Path, cve_id: str) -> tuple[dict[str, Any], str]:
    """Read one local benchmark row without consulting the optional NVD client."""
    if not path.is_file():
        return {}, ""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return {}, ""
    if not isinstance(payload, dict) or not isinstance(payload.get("cases"), list):
        return {}, ""
    for case in payload["cases"]:
        if isinstance(case, dict) and str(case.get("cve_id", "")).strip().upper() == cve_id:
            return case, str(payload.get("labels_source", ""))
    return {}, str(payload.get("labels_source", ""))


from flask import Flask, Response, jsonify, redirect, render_template, request, url_for

from gui.demo_workspace import analysis_view, markdown_report, verified_run_files, workflow_view
from gui.saved_inference import (
    SAVED_INFERENCE_CVE,
    SavedInferenceArtifactError,
    load_saved_resume6_inference,
)
from vuln2action.connectors.catalog import parse_cpe
from vuln2action.connectors.cve_resolution import CveResolution, CveResolver
from vuln2action.connectors.nvd import NvdClient
from vuln2action.domain import EvidenceBundle
from vuln2action.exploitdb import DirectCveMapper, build_exploitdb_view, load_semantic_index
from vuln2action.generation.exploit_code import build_exploit_code
from vuln2action.generation.flow_dataset import PHASES, phase_steps
from vuln2action.generation.poc import build_poc_draft
from vuln2action.mapping import (
    capec_sort_key,
    load_selection_dataset,
)
from vuln2action.mapping.exploitdb_service import ExploitMappingService
from vuln2action.mapping.shared_capec import (
    RANKING_METHODS,
    RelationshipCatalog,
    SharedCapecService,
)
from vuln2action.pipeline.e2e import E2EPipelineService
from vuln2action.pipeline.review import (
    list_review_events,
    record_feedback,
    record_mapping_review,
)


def _load_predictions(path: Path) -> dict[str, dict[str, Any]]:
    predictions: dict[str, dict[str, Any]] = {}
    if not path.is_file():
        return predictions
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            row = json.loads(line)
            if row.get("selected_capec_id"):
                predictions[row["cve_id"]] = row
    return predictions


def _load_technique_map(path: Path) -> dict[str, dict[str, Any]]:
    mapping: dict[str, dict[str, Any]] = {}
    if not path.is_file():
        return mapping
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            row = json.loads(line)
            mapping[row["technique"]] = row
    return mapping


def _load_exploitdb_semantic(
    path: Path,
) -> tuple[dict[str, list[dict[str, Any]]] | None, dict[str, Any], str]:
    """Load precomputed Word2Vec candidates with manifest-checked provenance."""
    return load_semantic_index(path)


def build_generation_view(
    *,
    provider: str,
    status: str,
    generated_flow: list[dict[str, Any]] | None = None,
    reason: str = "",
    reference_is_sample: bool = False,
    checkpoint_id: str | None = None,
    checkpoint_sha256: str | None = None,
    provenance_status: str = "UNAVAILABLE",
    input_protocol: str = "",
    context_sources: list[str] | None = None,
) -> dict[str, Any]:
    if status == "generated" and not generated_flow:
        raise ValueError("generated status requires a non-empty generated_flow")
    if status == "generated" and provider == "simulated":
        raise ValueError("simulated provider cannot report generated status")
    if status in {"generated", "simulated"} and provider == "unavailable":
        raise ValueError("unavailable provider cannot produce a generated flow")
    if status == "failed" and not reason:
        raise ValueError("failed status requires a reason")
    if (
        status in {"not_generated", "unavailable", "failed", "sample_flow"}
        and generated_flow is not None
    ):
        raise ValueError(f"{status} status cannot carry a generated_flow")
    return {
        "provider": provider,
        "status": status,
        "generated_flow": generated_flow,
        "reason": reason,
        "reference_is_sample": reference_is_sample,
        "checkpoint_id": checkpoint_id,
        "checkpoint_sha256": checkpoint_sha256,
        "provenance_status": provenance_status,
        "input_protocol": input_protocol,
        "context_sources": context_sources or [],
    }


def _flow_view(capec: Any, technique_map: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    grouped = phase_steps(capec)
    view: list[dict[str, Any]] = []
    for phase in PHASES:
        steps: list[dict[str, Any]] = []
        for step in grouped[phase]:
            techniques = []
            exploit_code = []
            for technique in step.techniques:
                match = technique_map.get(technique)
                techniques.append(
                    {
                        "text": technique,
                        "exploit_id": match.get("exploit_id", "") if match else "",
                        "exploit_description": match.get("description", "") if match else "",
                        "score": match.get("score", 0.0) if match else 0.0,
                    }
                )
                if match and match.get("exploit_code_snippet"):
                    exploit_code.append(
                        {
                            "technique": technique,
                            "exploit_id": match.get("exploit_id", ""),
                            "snippet": match["exploit_code_snippet"],
                            "source_url": match.get("exploit_code_source_url", ""),
                        }
                    )
            step_view = {
                "step": step.step,
                "description": step.description,
                "techniques": techniques,
            }
            if exploit_code:
                step_view["exploit_code"] = exploit_code
            steps.append(step_view)
        view.append({"phase": phase, "steps": steps})
    return view


def _generated_flow_view(
    steps: list[dict[str, Any]], technique_map: dict[str, dict[str, Any]]
) -> list[dict[str, Any]]:
    """Shape parsed T5 steps into the same view contract as the reference flow."""
    grouped: dict[str, list[dict[str, Any]]] = {phase: [] for phase in PHASES}
    for index, item in enumerate(steps, start=1):
        phase = item.get("phase")
        if phase not in grouped:
            continue
        techniques = []
        exploit_code = []
        for technique in item.get("techniques", []):
            match = technique_map.get(technique)
            techniques.append(
                {
                    "text": technique,
                    "exploit_id": match.get("exploit_id", "") if match else "",
                    "exploit_description": match.get("description", "") if match else "",
                    "score": match.get("score", 0.0) if match else 0.0,
                }
            )
            if match and match.get("exploit_code_snippet"):
                exploit_code.append(
                    {
                        "technique": technique,
                        "exploit_id": match.get("exploit_id", ""),
                        "snippet": match["exploit_code_snippet"],
                        "source_url": match.get("exploit_code_source_url", ""),
                    }
                )
        step_view = {
            "step": index,
            "description": item.get("description", ""),
            "techniques": techniques,
        }
        if exploit_code:
            step_view["exploit_code"] = exploit_code
        grouped[phase].append(step_view)
    return [{"phase": phase, "steps": grouped[phase]} for phase in PHASES]


def create_app(
    dataset_dir: str | Path = "data/processed/reproduction",
    predictions_path: str | Path | None = None,
    technique_map_path: str | Path | None = None,
    checkpoint_path: str | Path | None = None,
    generator: Any | None = None,
    benchmark_path: str | Path | None = None,
    nvd_client: Any | None = None,
    enable_nvd_lookup: bool | None = None,
    exploitdb_metadata_path: str | Path | None = None,
    exploitdb_semantic_path: str | Path | None = None,
    capec_xml_path: str | Path | None = None,
    capec_ranking_method: str | None = None,
    capec_status_policy: str | None = None,
    enable_generation: bool = True,
    saved_inference_path: str | Path | None = None,
    stage2_checkpoint: str | Path | None = None,
    stage2_generator: Any | None = None,
    demo_benchmark_path: str | Path | None = None,
) -> Flask:
    root = Path(dataset_dir)
    try:
        dataset = load_selection_dataset(root)
    except FileNotFoundError as exc:
        raise RuntimeError(
            f"GUI dataset is incomplete at {root}: {exc}. "
            "Run scripts/build_reproduction_dataset.py to create it, "
            "or pass dataset_dir= to create_app(). No data is downloaded automatically."
        ) from exc
    predictions_file = (
        Path(predictions_path)
        if predictions_path is not None
        else root / "capec_selection" / "capec_predictions_word2vec_all.jsonl"
    )
    technique_file = (
        Path(technique_map_path)
        if technique_map_path is not None
        else root / "flow_dataset_stage2" / "technique_exploit_map.jsonl"
    )
    predictions = _load_predictions(predictions_file)
    technique_map = _load_technique_map(technique_file)
    direct_mapper = DirectCveMapper.from_jsonl(
        Path(exploitdb_metadata_path)
        if exploitdb_metadata_path is not None
        else _ROOT / "data" / "external" / "exploitdb" / "metadata.jsonl"
    )
    semantic_index, semantic_config, semantic_status = _load_exploitdb_semantic(
        Path(exploitdb_semantic_path)
        if exploitdb_semantic_path is not None
        else _ROOT / "data" / "processed" / "exploitdb_mapping" / "technique_edb_word2vec.jsonl"
    )
    ranking_method = (
        capec_ranking_method
        or os.environ.get("V2A_CAPEC_RANKING_METHOD", "flask_tfidf_legacy").strip()
    )
    if ranking_method not in RANKING_METHODS:
        raise ValueError("capec_ranking_method must be one of: " + ", ".join(RANKING_METHODS))
    status_policy = (
        capec_status_policy or os.environ.get("V2A_CAPEC_STATUS_POLICY", "include_all").strip()
    )
    try:
        relationship_catalog = RelationshipCatalog.load(capec_xml_path)
        capec_service = SharedCapecService(
            relationship_catalog, dataset.capecs, status_policy=status_policy
        )
        capec_service_error = ""
    except (OSError, ValueError) as exc:
        capec_service = None
        capec_service_error = str(exc)
    benchmark_file = (
        Path(benchmark_path)
        if benchmark_path is not None
        else _ROOT / "evaluation" / "datasets" / "retrieval_benchmark.json"
    )
    if demo_benchmark_path is not None:
        demo_benchmark_file = Path(demo_benchmark_path)
    elif DEFAULT_DEMO_BENCHMARK.is_file():
        demo_benchmark_file = DEFAULT_DEMO_BENCHMARK
    else:
        demo_benchmark_file = None
    use_nvd = (
        enable_nvd_lookup
        if enable_nvd_lookup is not None
        else os.environ.get("V2A_ENABLE_NVD_LOOKUP", "").strip().lower() in {"1", "true", "yes"}
    )
    resolver = CveResolver(
        reproduction_records=dataset.cves,
        reproduction_source_uri=(root / "cves.jsonl").as_posix(),
        benchmark_path=benchmark_file,
        extra_benchmark_paths=(demo_benchmark_file,) if demo_benchmark_file else (),
        nvd_client=nvd_client
        if nvd_client is not None
        else (NvdClient(timeout=10.0, max_retries=1) if use_nvd else None),
        enable_nvd=use_nvd,
    )

    generator_error = ""
    if not enable_generation:
        generator = None
        generator_mode = "disabled"
    elif generator is not None:
        generator_mode = "enabled_injected"
    else:
        requested = checkpoint_path or os.environ.get("V2A_GUI_CHECKPOINT", "").strip()
        if not requested:
            generator = None
            generator_mode = "reference_only"
        else:
            candidate = Path(requested)
            if candidate.is_file():
                candidate = candidate.parent
            if candidate.is_dir() and (candidate / "model.safetensors").is_file():
                try:
                    from vuln2action.generation.t5 import T5Generator
                except ImportError:
                    generator_error = (
                        "Optional T5 dependencies are not installed; T5 generation is "
                        "not available. The CAPEC reference flow is shown instead."
                    )
                    generator_mode = "unavailable_dependency"
                except Exception as exc:  # noqa: BLE001 - keep the read-only GUI available
                    generator_error = (
                        f"T5 generator initialization failed ({type(exc).__name__}); T5 "
                        "generation is not available. The CAPEC reference flow is shown instead."
                    )
                    generator_mode = "unavailable_error"
                else:
                    generator = T5Generator(checkpoint=candidate)
                    generator_mode = "enabled_explicit"
            else:
                generator_error = (
                    "Configured T5 checkpoint is missing or incomplete; T5 generation "
                    "is not available. The CAPEC reference flow is shown instead."
                )
                generator_mode = "unavailable_checkpoint"

    stage2_service = None
    stage2_error = ""
    requested_stage2 = (
        stage2_generator
        if stage2_generator is not None
        else stage2_checkpoint
        if stage2_checkpoint is not None
        else os.environ.get("V2A_GUI_STAGE2_CHECKPOINT", "").strip()
    )
    if stage2_generator is not None:
        stage2_service = stage2_generator
        stage2_mode = "enabled_injected"
    elif not requested_stage2:
        stage2_mode = "not_configured"
    else:
        stage2_candidate = Path(requested_stage2)
        if stage2_candidate.is_file():
            stage2_candidate = stage2_candidate.parent
        if stage2_candidate.is_dir() and (stage2_candidate / "model.safetensors").is_file():
            try:
                from vuln2action.generation.stage2 import Stage2TechniqueGenerator
            except ImportError:
                stage2_mode = "unavailable_dependency"
                stage2_error = "Optional T5 dependencies are not installed; Stage 2 is unavailable."
            else:
                stage2_service = Stage2TechniqueGenerator(checkpoint=stage2_candidate)
                stage2_mode = "enabled_explicit"
        else:
            stage2_mode = "unavailable_checkpoint"
            stage2_error = "Configured Stage-2 checkpoint is missing or incomplete."

    app = Flask(__name__, template_folder=str(Path(__file__).parent / "templates"))
    app.jinja_env.filters["http_url"] = _validated_http_url
    app.config["DATASET_DIR"] = str(root)
    app.config["PREDICTIONS_FILE"] = str(predictions_file)
    app.config["TECHNIQUE_MAP_FILE"] = str(technique_file)
    app.config["EXPLOITDB_DIRECT_MAPPER"] = direct_mapper
    app.config["EXPLOITDB_SEMANTIC_INDEX"] = semantic_index
    app.config["EXPLOITDB_SEMANTIC_STATUS"] = semantic_status
    app.config["CVE_RESOLVER"] = resolver
    app.config["CAPEC_SERVICE"] = capec_service
    app.config["CAPEC_RANKING_METHOD"] = ranking_method
    app.config["CAPEC_STATUS_POLICY"] = status_policy
    app.config["CAPEC_SERVICE_ERROR"] = capec_service_error
    app.config["GENERATOR_MODE"] = generator_mode
    app.config["GENERATOR_ERROR"] = generator_error
    app.config["SAVED_INFERENCE_PATH"] = str(
        Path(saved_inference_path)
        if saved_inference_path is not None
        else _ROOT / "artifacts" / "model-generated" / "resume6-cve-2021-44228-p3.3"
    )
    app.config["E2E_OUTPUT_ROOT"] = str(_ROOT / "artifacts" / "e2e_runs")
    app.config["E2E_MIN_AVAILABLE_MEMORY_BYTES"] = 4 * 1024**3
    app.config["STAGE2_OUTPUT_ROOT"] = str(_ROOT / "artifacts" / "stage2_runs")
    app.config["DEMO_BENCHMARK_PATH"] = str(demo_benchmark_file) if demo_benchmark_file else ""
    app.config["STAGE2_GENERATOR"] = stage2_service
    app.config["STAGE2_GENERATOR_MODE"] = stage2_mode
    app.config["STAGE2_GENERATOR_ERROR"] = stage2_error

    def analyze(
        cve_id: str,
        description: str,
        *,
        run_generation: bool = True,
        resolved: CveResolution | None = None,
    ) -> dict[str, Any]:
        resolution = (
            resolved if resolved is not None else resolver.resolve(cve_id) if cve_id else None
        )
        if cve_id and (resolution is None or resolution.cve is None):
            return {
                "error": resolution.message if resolution else "CVE resolution failed.",
                "error_code": resolution.status if resolution else "SOURCE_UNAVAILABLE",
                "resolution": resolution.model_dump() if resolution else None,
            }
        cve = resolution.cve if resolution else None
        if cve is not None:
            description = cve.description
        if not description.strip():
            return {
                "error": "Provide a CVE ID or a vulnerability description.",
                "error_code": "INSUFFICIENT_DESCRIPTION",
            }
        selection = None
        if capec_service:
            selection = capec_service.select_for_cwes(
                cve.cwe if cve else [],
                description,
                method=ranking_method,
                include_unrelated=not bool(cve),
            )
        selection_payload = (
            selection.model_dump()
            if selection
            else {
                "status": "SOURCE_UNAVAILABLE",
                "message": "Canonical CAPEC XML relationship source is unavailable.",
                "ranking_method": ranking_method,
                "candidate_count": 0,
                "results": [],
                "source_provenance": {},
                "warnings": ["Relationship fallback to capec.json is disabled."],
                "limitations": [],
            }
        )
        ranked_candidates = [row["capec_id"] for row in selection.results] if selection else []
        ranked_scores = (
            {row["capec_id"]: row["score"] for row in selection.results} if selection else {}
        )
        candidate_details = []
        for row in selection.results[:12] if selection else []:
            item = dict(row)
            # Keep the legacy GUI aliases while exposing the full service contract.
            item.setdefault("cwe_ids", list(row.get("related_cwe_ids", [])))
            item.setdefault("evidence_sources", [row.get("relationship_source", "")])
            candidate_details.append(item)
        selected_id = ranked_candidates[0] if ranked_candidates else None
        if (
            selected_id
            and ranking_method != "direct_relationship"
            and float(ranked_scores.get(selected_id, 0.0)) <= 0.0
        ):
            selected_id = None
        score = float(ranked_scores.get(selected_id, 0.0)) if selected_id else 0.0
        method = ranking_method
        capec = dataset.capecs.get(selected_id) if selected_id else None
        if capec is None and selected_id and capec_service:
            capec = capec_service.records.get(selected_id)
        cwe_edges = {
            row["capec_id"]: set(row["related_cwe_ids"])
            for row in (selection.results if selection else [])
            if row["related_cwe_ids"]
        }
        cwe_edge_sources = {
            row["capec_id"]: {
                cwe_id: {row["relationship_source"]} for cwe_id in row["related_cwe_ids"]
            }
            for row in (selection.results if selection else [])
            if row["related_cwe_ids"]
        }
        reference_flow = _flow_view(capec, technique_map) if capec else []
        code_provenance = []
        seen_code: set[tuple[str, str]] = set()
        for phase in reference_flow:
            for step in phase["steps"]:
                for item in step.get("exploit_code", []):
                    identity = (item["exploit_id"], json.dumps(item["source_url"], sort_keys=True))
                    if identity in seen_code:
                        continue
                    seen_code.add(identity)
                    match = technique_map.get(item["technique"], {})
                    source_url = item["source_url"]
                    code_provenance.append(
                        {
                            "exploit_id": item["exploit_id"],
                            "sha256": match.get("exploit_code_sha256", ""),
                            "source_url": (
                                source_url
                                if isinstance(source_url, str)
                                else json.dumps(source_url, sort_keys=True)
                            ),
                            "snippet": item["snippet"],
                        }
                    )
        generation = build_generation_view(
            provider="unavailable",
            status="unavailable",
            reason=(
                generator_error
                or (
                    "Reference-only mode: no T5 checkpoint was explicitly configured. "
                    "T5 generation is not available; only the CAPEC reference flow is shown."
                )
            ),
            reference_is_sample=not bool(cve_id),
        )
        if generator is not None and run_generation:
            checkpoint_id = getattr(generator, "checkpoint", None)
            from vuln2action.domain import RetrievedContext
            from vuln2action.generation.t5 import checkpoint_provenance

            provenance = checkpoint_provenance(checkpoint_id)
            model_contexts = (
                [
                    RetrievedContext(
                        source=capec.capec_id,
                        text=f"{capec.name}: {capec.description}",
                        score=max(0.0, min(1.0, float(score))),
                        backend="gui-capec-selection",
                    )
                ]
                if capec
                else []
            )
            try:
                from vuln2action.domain import CveRecord

                t5_cve = CveRecord(
                    cve_id=cve_id or "(description input)",
                    description=description,
                    cwe=[],
                )
                flow = generator.generate_flow(t5_cve, model_contexts)
                generated = _generated_flow_view(flow.steps, technique_map)
                if any(item["steps"] for item in generated):
                    generation = build_generation_view(
                        provider="t5",
                        status="generated",
                        generated_flow=generated,
                        reason="Observed model output; it has not been validated by the lab.",
                        checkpoint_id=provenance["checkpoint_id"],
                        checkpoint_sha256=provenance["sha256"],
                        provenance_status=provenance["status"],
                        input_protocol="CVE description only (Stage 1 training input)",
                        context_sources=[capec.capec_id] if capec else [],
                    )
                else:
                    generation = build_generation_view(
                        provider="t5",
                        status="failed",
                        reason="model produced no Explore/Experiment/Exploit steps",
                        checkpoint_id=provenance["checkpoint_id"],
                        checkpoint_sha256=provenance["sha256"],
                        provenance_status=provenance["status"],
                        input_protocol="CVE description only (Stage 1 training input)",
                        context_sources=[capec.capec_id] if capec else [],
                    )
            except TimeoutError:
                generation = build_generation_view(
                    provider="t5",
                    status="failed",
                    checkpoint_id=provenance["checkpoint_id"],
                    checkpoint_sha256=provenance["sha256"],
                    provenance_status=provenance["status"],
                    input_protocol="CVE description only (Stage 1 training input)",
                    context_sources=[capec.capec_id] if capec else [],
                    reason=(
                        "T5 generation timed out. Wait for the local model to finish, then "
                        "retry; or restart the GUI without --checkpoint for reference-only mode."
                    ),
                )
            except Exception:  # noqa: BLE001 - the read-only GUI must stay available
                generation = build_generation_view(
                    provider="t5",
                    status="failed",
                    checkpoint_id=provenance["checkpoint_id"],
                    checkpoint_sha256=provenance["sha256"],
                    provenance_status=provenance["status"],
                    input_protocol="CVE description only (Stage 1 training input)",
                    context_sources=[capec.capec_id] if capec else [],
                    reason=(
                        "T5 generation failed; the checkpoint could not be loaded or generation "
                        "did not complete. Retry, or restart without --checkpoint for reference-only mode."
                    ),
                )
        exploitdb_view = build_exploitdb_view(
            cve_id=cve_id,
            technique_texts=[
                technique
                for step in (capec.execution_flow if capec else [])
                for technique in step.techniques
            ],
            direct=direct_mapper,
            semantic_index=semantic_index,
            semantic_config=semantic_config,
            semantic_status=semantic_status,
        )
        description_only = resolution is None
        if description_only:
            # GUI presentation only: the backend direct mapper reports INVALID_CVE
            # for an empty cve_id; a description-only input is simply not applicable.
            direct_view = dict(exploitdb_view["direct_cve_mapping"])
            direct_view["status"] = "NOT_APPLICABLE"
            direct_view["message"] = (
                "No CVE ID was supplied; a direct ExploitDB CVE match is not applicable "
                "to a description-only input."
            )
            exploitdb_view = {**exploitdb_view, "direct_cve_mapping": direct_view}
        resolution_payload = (
            resolution.model_dump()
            if resolution
            else {
                "status": "DESCRIPTION_ONLY",
                "provider": "user_input",
                "source_uri": "",
                "source_record_id": "",
                "source_snapshot": "",
                "cwe_source": "",
                "resolved_at": "",
                "message": "No CVE ID was supplied; the description is unverified user input.",
            }
        )
        provider = str(resolution_payload.get("provider") or "")
        if description_only:
            record_kind = "description_only"
        elif provider == "local_reproduction_dataset":
            record_kind = "sample_fake"
        elif provider == "local_retrieval_benchmark":
            record_kind = "local_benchmark"
        elif provider == "NVD API 2.0":
            record_kind = "nvd_live"
        else:
            record_kind = "unknown"
        response = {
            "cve_id": cve_id or "(description input)",
            "description": description,
            "input_mode": "description_only" if description_only else "cve",
            "record_kind": record_kind,
            "resolution": resolution_payload,
            "cve_information": {
                "published": cve.published if cve else "",
                "modified": cve.modified if cve else "",
                "vuln_status": cve.vuln_status if cve else "",
                "cvss": cve.cvss if cve else None,
                "cwe_ids": list(cve.cwe) if cve else [],
                "cpe": list(cve.cpe) if cve else [],
                "products": [parse_cpe(value).model_dump(mode="json") for value in cve.cpe]
                if cve
                else [],
                "references": list(cve.references) if cve else [],
            },
            "weakness_mapping": {
                "status": "AVAILABLE" if cve and cve.cwe else "MAPPING_UNAVAILABLE",
                "method": "source-assigned CWE" if cve and cve.cwe else "unavailable",
                "source": resolution.cwe_source if resolution else "",
                "cwe_ids": list(cve.cwe) if cve else [],
            },
            "capec_mapping": {
                "status": selection_payload["status"]
                if selected_id
                else (
                    "SOURCE_UNAVAILABLE"
                    if capec_service is None
                    else "MAPPING_UNAVAILABLE"
                    if cve and not cwe_edges
                    else "PREDICTION_UNAVAILABLE"
                ),
                "kind": "indirect_cwe_to_capec_prediction"
                if cve
                else "description_similarity_prediction",
                "method": method,
                "source": selection_payload["source_provenance"].get(
                    "relationship_source", "unavailable"
                ),
                "evidence": [
                    {
                        "capec_id": capec_id,
                        "cwe_ids": sorted(cwe_ids),
                        "sources": sorted(
                            source
                            for source_set in cwe_edge_sources[capec_id].values()
                            for source in source_set
                        ),
                    }
                    for capec_id, cwe_ids in sorted(
                        cwe_edges.items(), key=lambda item: capec_sort_key(item[0])
                    )
                ],
                "selected_capec_id": selected_id,
                "score": score,
                "candidate_ranking_method": ranking_method,
                "message": (
                    "CAPEC is a scored prediction from CWE-linked candidates, not CVE→CAPEC ground truth."
                    if cve and selected_id
                    else selection_payload["message"]
                ),
                "shared_selection": selection_payload,
            },
            "capec_selection": selection_payload,
            "method": method,
            "selected_capec_id": capec.capec_id if capec else None,
            "selected_capec_name": capec.name if capec else "",
            "selected_capec_description": capec.description if capec else "",
            "score": score,
            "flow": reference_flow,
            "reference_flow": reference_flow,
            "generated_flow": generation["generated_flow"],
            "generation_status": generation,
            "candidates": candidate_details,
            "has_technique_mapping": bool(technique_map),
            "exploitdb": exploitdb_view,
        }
        if code_provenance:
            response["exploit_code_evidence"] = code_provenance
            response["evidence_bundle"] = EvidenceBundle(exploit_codes=code_provenance).model_dump(
                mode="json"
            )
        return response

    examples = _load_benchmark_examples(benchmark_file)
    workspace_examples = _load_case_ids_in_order(demo_benchmark_file) if demo_benchmark_file else []
    workspace_default_cve = workspace_examples[0] if workspace_examples else "CVE-2021-41773"

    def load_demo_artifact() -> tuple[dict[str, Any] | None, str]:
        try:
            return load_saved_resume6_inference(app.config["SAVED_INFERENCE_PATH"]), ""
        except SavedInferenceArtifactError as exc:
            return None, str(exc)

    def demo_dataset_context() -> dict[str, Any]:
        benchmark_case, benchmark_labels = _load_local_benchmark_case(
            benchmark_file, SAVED_INFERENCE_CVE
        )
        fixture_marker = root / "DEMO_FIXTURE.md"
        flow_dataset = root / "flow_dataset" / "flow_dataset.jsonl"
        try:
            dataset_label = root.resolve().relative_to(_ROOT).as_posix()
        except ValueError:
            dataset_label = "configured local dataset directory"
        return {
            "dataset_label": dataset_label,
            "fixture": fixture_marker.is_file(),
            "cve_rows": len(dataset.cves),
            "capec_rows": len(dataset.capecs),
            "candidate_rows": len(dataset.candidates),
            "primary_cve_in_fixture": SAVED_INFERENCE_CVE in dataset.cves,
            "primary_case": benchmark_case,
            "benchmark_labels": benchmark_labels,
            "flow_dataset_present": flow_dataset.is_file(),
            "builders": {
                "reproduction": (_ROOT / "scripts" / "build_reproduction_dataset.py").is_file(),
                "flows": (_ROOT / "scripts" / "build_flow_dataset.py").is_file(),
                "t5_dataset": (_ROOT / "scripts" / "build_t5_dataset.py").is_file(),
            },
        }

    def create_e2e_run(cve_id: str) -> tuple[dict[str, Any] | None, str, int]:
        if generator is None:
            return (
                None,
                (
                    "Live T5 generation is unavailable. Start the GUI with an explicit local "
                    "Resume6 checkpoint using --checkpoint or V2A_GUI_CHECKPOINT."
                ),
                503,
            )
        selected_lab = "cve-2021-41773-apache" if cve_id == "CVE-2021-41773" else ""
        service = E2EPipelineService(
            resolver,
            generator,
            mapping=ExploitMappingService(
                direct_mapper,
                semantic_index,
                semantic_config,
                semantic_status,
            ),
            output_root=app.config["E2E_OUTPUT_ROOT"],
            min_available_memory_bytes=app.config["E2E_MIN_AVAILABLE_MEMORY_BYTES"],
        )
        try:
            return service.run(cve_id, lab_id=selected_lab), "", 200
        except (OSError, TypeError, ValueError, RuntimeError) as exc:
            return None, f"E2E run could not be completed: {type(exc).__name__}: {exc}", 500

    def create_static_demo_run(cve_id: str, description: str = "") -> tuple[str | None, str, int]:
        """Persist a local/arbitrary CVE analysis and labelled reference workflow; no inference."""
        from vuln2action.domain import CveRecord
        from vuln2action.generation.reference import (
            GenericReferenceWorkflowGenerator,
            ReferenceWorkflowGenerator,
        )
        from vuln2action.pipeline.action_review import expected_request
        from vuln2action.pipeline.analyze import analyze_cve
        from vuln2action.reproduction.action_adapter import propose_action
        from vuln2action.reproduction.lab_preflight import inspect_lab_preflight

        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
            return None, "Enter a CVE ID in the form CVE-YYYY-NNNN.", 422
        benchmark_case: dict[str, Any] = {}
        if demo_benchmark_file:
            benchmark_case, _ = _load_local_benchmark_case(demo_benchmark_file, cve_id)
        if not benchmark_case:
            benchmark_case, _ = _load_local_benchmark_case(benchmark_file, cve_id)
        resolution = resolver.resolve(cve_id)
        if resolution.cve is None:
            if not description:
                if resolution.status == "SOURCE_UNAVAILABLE":
                    return None, resolution.message, 503
                if resolution.status == "CVE_NOT_FOUND":
                    message = (
                        f"{cve_id} was not found in NVD or local data. Paste a description "
                        "for an unverified description-only analysis."
                    )
                    return None, message, 404
                message = (
                    f"{cve_id} is not in the local CVE benchmark or T8 test demo set. "
                    "Start the GUI with --nvd-lookup for a live NVD lookup, or paste a "
                    "description for an unverified description-only analysis."
                )
                return None, message, 404
            analysis = analyze("", description, run_generation=False)
            if analysis.get("error"):
                return None, analysis["error"], 422
            analysis["cve_id"] = cve_id
            analysis["input_mode"] = "cve_description_unverified"
            analysis["resolution"]["message"] = (
                f"{cve_id} was not resolved locally ({resolution.status}). This run analyzes "
                "the user-pasted description as unverified text; no CVE record or CWE was verified."
            )
            resolution_payload = dict(analysis["resolution"])
            cve_payload = None
        else:
            analysis = analyze(cve_id, "", run_generation=False, resolved=resolution)
            if analysis.get("error"):
                return None, analysis["error"], 422
            resolution_payload = resolution.model_dump()
            cve_payload = resolution.cve.model_dump(mode="json")
        run_id = f"{datetime.now(UTC):%Y%m%dT%H%M%S}-{uuid.uuid4().hex[:12]}"
        run_dir = Path(app.config["E2E_OUTPUT_ROOT"]) / run_id
        workflow = None
        contexts = []
        preflight = None
        preview = None
        if resolution.cve is not None and cve_id == "CVE-2021-41773":
            cve = resolution.cve.model_copy(update={"lab_id": "cve-2021-41773-apache"})
            outcome = analyze_cve(
                cve,
                provider="reference_workflow",
                backend="keyword",
                capec_method="",
                generator_override=ReferenceWorkflowGenerator(),
            )
            workflow = outcome.workflow
            contexts = [
                {"source": item.source, "score": item.score, "backend": item.backend}
                for item in outcome.contexts
            ]
            preflight = inspect_lab_preflight("cve-2021-41773-apache")
            preview = propose_action(workflow, expected_request(run_id, workflow))
        else:
            generic_cve = (
                resolution.cve
                if resolution.cve is not None
                else CveRecord(
                    cve_id=cve_id,
                    description=str(analysis.get("description") or description),
                )
            )
            workflow = GenericReferenceWorkflowGenerator().generate(generic_cve, [])
        safe_analysis = analysis_view(analysis)
        safe_analysis["retrieval_contexts"] = contexts
        payload = {
            "run_id": run_id,
            "created_at": datetime.now(UTC).isoformat(),
            "demo_kind": "STATIC_WORKSPACE",
            "demo_split": str(benchmark_case.get("dataset_split", "")),
            "cve_id": cve_id,
            "state": "STATIC_DEMO" if workflow else "ANALYSIS_ONLY",
            "workflow_source": "DEMO_FALLBACK" if workflow else "UNAVAILABLE",
            "generation_status": "NOT_RUN",
            "generation_reason": (
                "No local T5 inference was requested; the Apache lab reference workflow is "
                "labelled DEMO_FALLBACK (not model output)."
                if workflow and workflow.lab_id
                else "No local T5 inference was requested; a static reference workflow derived "
                "from the CVE text is labelled DEMO_FALLBACK (not model output)."
                if workflow
                else "No reference workflow is configured for this CVE; analysis only."
            ),
            "resolution": resolution_payload,
            "cve": cve_payload,
            "demo_analysis": safe_analysis,
            "workflow": workflow.model_dump(mode="json") if workflow else None,
            "workflow_validation": {"status": "REFERENCE_ONLY; NOT_MODEL_GENERATED"}
            if workflow
            else None,
            "exploit_mapping": safe_analysis["exploitdb"],
            "lab_preflight": preflight,
            "lab_execution": "NOT_RUN",
            "reproduction_verdict": "NOT_RUN",
            "execution_plan": None,
            "action_preview": preview,
        }
        stages = [
            {
                "name": "cve_resolution",
                "status": resolution_payload["status"],
                "provider": resolution_payload["provider"],
            },
            {"name": "mapping", "status": "STATIC_CANDIDATES"},
            {"name": "workflow", "status": payload["workflow_source"]},
            {
                "name": "preflight",
                "status": preflight["status"] if preflight else "NO_COMPATIBLE_LAB",
            },
            {"name": "execution", "status": "EXECUTION_NOT_IMPLEMENTED"},
        ]
        try:
            run_dir.mkdir(parents=True, exist_ok=False)
            E2EPipelineService._save(run_dir, payload, stages)
        except (OSError, TypeError, ValueError, RuntimeError) as exc:
            return None, f"Could not save the demo: {type(exc).__name__}.", 500
        return run_id, "", 201

    def static_demo_report(run_id: str) -> tuple[dict[str, Any] | None, str]:
        from vuln2action.domain import Workflow
        from vuln2action.pipeline.e2e import inspect_action_readiness
        from vuln2action.reproduction.lab_preflight import inspect_lab_preflight

        payload, error = read_e2e_artifact(run_id, "run_metadata.json")
        if payload is None or payload.get("demo_kind") != "STATIC_WORKSPACE":
            return None, error or "Run does not belong to the demo workspace."
        run_dir = Path(app.config["E2E_OUTPUT_ROOT"]) / run_id
        try:
            evidence = verified_run_files(run_dir)
            workflow = None
            review = None
            preflight = None
            if payload.get("workflow"):
                workflow_data, error = read_e2e_artifact(run_id, "workflow.json")
                if workflow_data is None:
                    return None, error
                workflow = Workflow.model_validate(workflow_data)
                if workflow.lab_id:
                    preflight = inspect_lab_preflight(workflow.lab_id)
                    current = inspect_action_readiness(run_dir, workflow, preflight=preflight)
                    review = {
                        "readiness": current["readiness"],
                        "proposals": current["proposals"],
                        "execution_status": current["execution_status"],
                    }
            if payload.get("execution_status") != "EXECUTION_NOT_IMPLEMENTED":
                return None, "Run execution status is invalid."
            analysis = payload["demo_analysis"]
            capec = analysis.get("capec", {})
            cwe = analysis.get("cwe", {})
            return {
                "run_id": run_id,
                "created_at": payload["created_at"],
                "cve_id": payload["cve_id"],
                "demo_split": payload.get("demo_split", ""),
                "analysis": analysis,
                "workflow_source": payload["workflow_source"],
                "generation_status": payload["generation_status"],
                "generation_reason": payload["generation_reason"],
                "workflow": workflow.model_dump(mode="json") if workflow else None,
                "workflow_steps": workflow_view(workflow),
                "poc": build_poc_draft(
                    workflow,
                    getattr(workflow, "lab_id", None),
                    analysis.get("description", ""),
                )
                if workflow
                else None,
                "exploit_code": build_exploit_code(
                    workflow,
                    analysis.get("description", ""),
                    cwe_ids=tuple(cwe.get("cwe_ids") or ()),
                    capec_name=capec.get("selected_capec_name")
                    or capec.get("selected_capec_id")
                    or "",
                )
                if workflow
                else None,
                "action_preview": payload.get("action_preview"),
                "review": review,
                "preflight": preflight,
                "stage2": read_stage2_suggestions(run_id),
                "evidence": evidence,
                "evidence_source": "LOCAL_STATIC_DEMO",
                "execution_status": "EXECUTION_NOT_IMPLEMENTED",
                "lab_execution": "NOT_RUN",
                "reproduction_verdict": "NOT_RUN",
                "limitations": [
                    "Reference workflow was NOT generated by T5 for this CVE."
                    if workflow
                    else "No workflow, PoC draft or exploit reference is configured for this CVE; "
                    "this run is analysis only.",
                    (
                        "PoC draft and exploit code are static, non-executing reference templates; "
                        "they do not prove exploitability."
                    ),
                    "CAPEC and ExploitDB entries are candidates or metadata associations.",
                    "No image, container, probe or exploit was executed.",
                ],
            }, ""
        except (OSError, ValueError, TypeError, KeyError) as exc:
            return None, f"Evidence is invalid or cannot be reloaded: {type(exc).__name__}."

    def read_e2e_artifact(run_id: str, filename: str) -> tuple[dict[str, Any] | None, str]:
        if not re.fullmatch(r"\d{8}T\d{6}-[0-9a-f]{12}", run_id):
            return None, "Invalid run id."
        root = Path(app.config["E2E_OUTPUT_ROOT"]).resolve()
        run_dir = root / run_id
        if (
            run_dir.is_symlink()
            or not run_dir.is_dir()
            or not run_dir.resolve().is_relative_to(root)
        ):
            return None, "Run artifact directory is unavailable or unsafe."
        manifest_path = run_dir / "evidence_manifest.json"
        artifact_path = run_dir / filename
        try:
            if manifest_path.is_symlink() or not manifest_path.is_file():
                return None, "Run evidence manifest is unavailable or unsafe."
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            expected = manifest["files"][filename]
            if artifact_path.is_symlink() or not artifact_path.resolve().is_relative_to(run_dir):
                return None, "Run artifact file is unsafe."
            content = artifact_path.read_bytes()
            import hashlib

            if (
                hashlib.sha256(content).hexdigest() != expected["sha256"]
                or len(content) != expected["size_bytes"]
            ):
                return None, "Run artifact failed its evidence hash check."
            return json.loads(content), ""
        except (OSError, UnicodeError, ValueError, KeyError, TypeError):
            return None, "Run artifact is missing, malformed, or failed integrity verification."

    def read_stage2_suggestions(run_id: str) -> dict[str, Any] | None:
        """Reload persisted Stage-2 suggestions only when their digest still matches."""
        import hashlib

        if not re.fullmatch(r"\d{8}T\d{6}-[0-9a-f]{12}", run_id):
            return None
        root = Path(app.config["STAGE2_OUTPUT_ROOT"]).resolve()
        run_dir = root / run_id
        data_path = run_dir / "stage2_suggestions.json"
        digest_path = run_dir / "stage2_suggestions.sha256"
        try:
            if run_dir.is_symlink() or not run_dir.is_dir() or not run_dir.is_relative_to(root):
                return None
            if data_path.is_symlink() or digest_path.is_symlink():
                return None
            content = data_path.read_bytes()
            if (
                hashlib.sha256(content).hexdigest()
                != digest_path.read_text(encoding="ascii").strip()
            ):
                return None
            return json.loads(content)
        except (OSError, UnicodeError, ValueError):
            return None

    def write_stage2_suggestions(run_id: str, suggestions: dict[str, Any]) -> None:
        import hashlib

        run_dir = Path(app.config["STAGE2_OUTPUT_ROOT"]) / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        content = (json.dumps(suggestions, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        target = run_dir / "stage2_suggestions.json"
        temporary = target.with_suffix(".json.tmp")
        temporary.write_bytes(content)
        temporary.replace(target)
        (run_dir / "stage2_suggestions.sha256").write_text(
            hashlib.sha256(content).hexdigest() + "\n", encoding="ascii"
        )

    def demo_mapping_context() -> dict[str, Any]:
        direct = direct_mapper.map(SAVED_INFERENCE_CVE)
        lab_root = _ROOT / "labs" / "cve-2021-41773-apache"
        return {
            "direct": direct,
            "direct_record_count": direct_mapper.record_count,
            "direct_metadata_hash_status": direct_mapper.metadata_artifact_hash_status,
            "direct_data_error": direct_mapper.data_error,
            "semantic_status": semantic_status,
            "semantic_technique_count": len(semantic_index or {}),
            "semantic_config": semantic_config,
            "technique_map_count": len(technique_map),
            "technique_map_path": str(technique_file),
            "capec_relationships_available": capec_service is not None,
            "capec_relationship_error": capec_service_error,
            "lab_definition_present": (lab_root / "lab.yaml").is_file(),
            "lab_verifier_present": (lab_root / "validation" / "verifier.py").is_file(),
            "feedback_pipeline": False,
            "feedback_retraining_pipeline": False,
            "t5_training_script_present": (_ROOT / "scripts" / "train_t5.py").is_file(),
        }

    @app.get("/")
    def index() -> str:
        return render_template(
            "index.html",
            result=None,
            error="",
            examples=examples,
            input_cve_id="",
            input_description="",
        )

    @app.get("/demo")
    def e2e_overview() -> str:
        artifact, artifact_error = load_demo_artifact()
        return render_template(
            "e2e_overview.html",
            demo_active="overview",
            artifact=artifact,
            artifact_error=artifact_error,
        )

    @app.route("/demo/workspace", methods=["GET", "POST"])
    def demo_workspace() -> Any:
        cve_id = request.form.get("cve_id", workspace_default_cve).strip().upper()
        description = request.form.get("description", "").strip()
        if request.method == "POST":
            origin = request.headers.get("Origin") or request.headers.get("Referer")
            if (
                request.remote_addr not in {"127.0.0.1", "::1"}
                or urlsplit(request.host_url).hostname not in {"localhost", "127.0.0.1", "::1"}
                or request.headers.get("Sec-Fetch-Site") == "cross-site"
                or origin
                and urlsplit(origin).netloc != urlsplit(request.host_url).netloc
            ):
                return jsonify({"error": "LOCAL_DEMO_ONLY"}), 403
            run_id, error, status = create_static_demo_run(cve_id, description)
            if run_id:
                return redirect(url_for("demo_workspace_result", run_id=run_id), code=303)
            return render_template(
                "demo_workspace.html",
                report=None,
                error=error,
                cve_id=cve_id,
                description=description,
                examples=workspace_examples,
                t5_available=generator is not None,
                stage2_available=app.config["STAGE2_GENERATOR"] is not None,
                stage2_error="",
            ), status
        return render_template(
            "demo_workspace.html",
            report=None,
            error="",
            cve_id=cve_id,
            description=description,
            examples=workspace_examples,
            t5_available=generator is not None,
            stage2_available=app.config["STAGE2_GENERATOR"] is not None,
            stage2_error="",
        )

    @app.get("/demo/workspace/runs/<run_id>")
    def demo_workspace_result(run_id: str) -> Any:
        report, error = static_demo_report(run_id)
        return render_template(
            "demo_workspace.html",
            report=report,
            error=error,
            cve_id=report["cve_id"] if report else workspace_default_cve,
            description="",
            examples=workspace_examples,
            t5_available=generator is not None,
            stage2_available=app.config["STAGE2_GENERATOR"] is not None,
            stage2_error="",
        ), 200 if report else 409

    @app.get("/demo/workspace/runs/<run_id>/download/<kind>")
    def demo_workspace_download(run_id: str, kind: str) -> Any:
        if kind not in {"json", "md", "workflow", "poc", "exploit"}:
            return jsonify({"error": "Unsupported report format."}), 404
        report, error = static_demo_report(run_id)
        if report is None:
            return jsonify({"error": error}), 409
        if kind == "workflow" and report["workflow"] is None:
            return jsonify({"error": "Workflow unavailable."}), 404
        if kind == "poc" and report["poc"] is None:
            return jsonify({"error": "PoC draft unavailable."}), 404
        if kind == "exploit" and report["exploit_code"] is None:
            return jsonify({"error": "Generated exploit code unavailable."}), 404
        if kind == "exploit":
            code = report["exploit_code"]
            return Response(
                code["script"],
                mimetype="text/x-python",
                headers={
                    "Content-Disposition": (
                        f'attachment; filename="vuln2action-{run_id}-{code["filename"]}"'
                    )
                },
            )
        body = (
            json.dumps(
                report["workflow"]
                if kind == "workflow"
                else report["poc"]
                if kind == "poc"
                else report,
                indent=2,
                ensure_ascii=False,
            )
            + "\n"
            if kind != "md"
            else markdown_report(report)
        )
        extension = "json" if kind in {"workflow", "poc"} else kind
        return Response(
            body,
            mimetype="application/json" if kind != "md" else "text/markdown",
            headers={
                "Content-Disposition": f'attachment; filename="vuln2action-{run_id}-{kind}.{extension}"'
            },
        )

    @app.post("/demo/workspace/runs/<run_id>/stage2")
    def demo_workspace_stage2(run_id: str) -> Any:
        origin = request.headers.get("Origin") or request.headers.get("Referer")
        if (
            request.remote_addr not in {"127.0.0.1", "::1"}
            or urlsplit(request.host_url).hostname not in {"localhost", "127.0.0.1", "::1"}
            or request.headers.get("Sec-Fetch-Site") == "cross-site"
            or origin
            and urlsplit(origin).netloc != urlsplit(request.host_url).netloc
        ):
            return jsonify({"error": "LOCAL_DEMO_ONLY"}), 403
        payload, error = read_e2e_artifact(run_id, "run_metadata.json")
        if payload is None or payload.get("demo_kind") != "STATIC_WORKSPACE":
            return jsonify({"error": error or "Run does not belong to the demo workspace."}), 404
        report, report_error = static_demo_report(run_id)
        if report is None:
            return jsonify({"error": report_error}), 409
        service = app.config.get("STAGE2_GENERATOR")
        page = {
            "report": report,
            "error": "",
            "cve_id": report["cve_id"],
            "description": "",
            "examples": workspace_examples,
            "t5_available": generator is not None,
            "stage2_available": service is not None,
        }
        if service is None:
            return render_template(
                "demo_workspace.html",
                **page,
                stage2_error="Stage 2 checkpoint is not configured (--stage2-checkpoint).",
            ), 503
        resolution = resolver.resolve(payload["cve_id"])
        if resolution.cve is None:
            return render_template(
                "demo_workspace.html", **page, stage2_error="CVE is unavailable for Stage 2."
            ), 409
        try:
            suggestions = service.suggest(resolution.cve)
            suggestions["run_id"] = run_id
            suggestions["created_at"] = datetime.now(UTC).isoformat()
            write_stage2_suggestions(run_id, suggestions)
        except (RuntimeError, ValueError, OSError) as exc:
            return render_template(
                "demo_workspace.html",
                **page,
                stage2_error=f"Stage 2 could not run: {type(exc).__name__}.",
            ), 503
        return redirect(url_for("demo_workspace_result", run_id=run_id), code=303)

    @app.get("/demo/stage-1")
    def e2e_stage_1() -> str:
        return render_template(
            "e2e_stage_1.html",
            demo_active="stage-1",
            data=demo_dataset_context(),
        )

    def render_saved_inference() -> tuple[str, int] | str:
        artifact, error = load_demo_artifact()
        if error:
            return render_template(
                "saved_inference.html",
                artifact=None,
                error=error,
                demo_active="stage-2",
                live_generation_available=generator is not None,
            ), 503
        return render_template(
            "saved_inference.html",
            artifact=artifact,
            error="",
            demo_active="stage-2",
            live_generation_available=generator is not None,
        )

    @app.get("/demo/stage-2")
    def e2e_stage_2() -> tuple[str, int] | str:
        return render_saved_inference()

    @app.post("/demo/run")
    def e2e_live_run() -> tuple[str, int] | str:
        cve_id = request.form.get("cve_id", "").strip().upper()
        result, error, status = create_e2e_run(cve_id)
        return render_template(
            "e2e_run_result.html",
            result=result,
            error=error,
            demo_active="stage-2",
            live_generation_available=generator is not None,
        ), status if result is None or result.get("state") != "FAILED" else 422

    @app.post("/api/e2e/runs")
    def api_create_e2e_run() -> tuple[Any, int]:
        body = request.get_json(silent=True)
        cve_id = str(body.get("cve_id", "")).strip().upper() if isinstance(body, dict) else ""
        if not cve_id:
            return jsonify({"error": "JSON body must contain cve_id."}), 422
        result, error, status = create_e2e_run(cve_id)
        if result is None:
            return jsonify({"error": error}), status
        return jsonify(result), 422 if result.get("state") == "FAILED" else 201

    @app.get("/api/e2e/runs/<run_id>")
    def api_get_e2e_run(run_id: str) -> tuple[Any, int]:
        result, error = read_e2e_artifact(run_id, "run_metadata.json")
        return (jsonify(result), 200) if result is not None else (jsonify({"error": error}), 404)

    @app.get("/api/e2e/runs/<run_id>/workflow")
    def api_get_e2e_workflow(run_id: str) -> tuple[Any, int]:
        result, error = read_e2e_artifact(run_id, "workflow.json")
        return (jsonify(result), 200) if result is not None else (jsonify({"error": error}), 404)

    @app.get("/api/e2e/runs/<run_id>/mapping")
    def api_get_e2e_mapping(run_id: str) -> tuple[Any, int]:
        result, error = read_e2e_artifact(run_id, "exploit_candidates.json")
        return (jsonify(result), 200) if result is not None else (jsonify({"error": error}), 404)

    @app.get("/api/e2e/runs/<run_id>/evidence")
    def api_get_e2e_evidence(run_id: str) -> tuple[Any, int]:
        if not re.fullmatch(r"\d{8}T\d{6}-[0-9a-f]{12}", run_id):
            return jsonify({"error": "Invalid run id."}), 404
        root = Path(app.config["E2E_OUTPUT_ROOT"]).resolve()
        run_dir = root / run_id
        manifest = run_dir / "evidence_manifest.json"
        if run_dir.is_symlink() or not run_dir.is_dir() or not manifest.is_file():
            return jsonify({"error": "Run evidence is unavailable."}), 404
        try:
            return jsonify(json.loads(manifest.read_text(encoding="utf-8"))), 200
        except (OSError, ValueError, json.JSONDecodeError):
            return jsonify({"error": "Run evidence manifest is malformed."}), 409

    @app.get("/api/e2e/runs/<run_id>/final-report")
    def api_get_e2e_final_report(run_id: str) -> tuple[Any, int]:
        result, error = read_e2e_artifact(run_id, "final_report.json")
        return (jsonify(result), 200) if result is not None else (jsonify({"error": error}), 404)

    @app.route("/api/e2e/runs/<run_id>/actions", methods=["GET", "POST"])
    @app.route("/demo/runs/<run_id>/actions", methods=["GET", "POST"])
    def action_reviews(run_id: str) -> Any:
        from urllib.parse import urlsplit

        from pydantic import ValidationError

        from vuln2action.domain import Workflow
        from vuln2action.pipeline.action_review import ReviewStore
        from vuln2action.pipeline.e2e import inspect_action_readiness
        from vuln2action.reproduction.action_adapter import ActionRequest, canonical_hash

        # This application has a local configured identity, not remote authentication.
        origin = request.headers.get("Origin") or request.headers.get("Referer")
        if (
            request.remote_addr not in {"127.0.0.1", "::1"}
            or urlsplit(request.host_url).hostname not in {"localhost", "127.0.0.1", "::1"}
            or request.headers.get("Sec-Fetch-Site") == "cross-site"
            or origin
            and urlsplit(origin).netloc != urlsplit(request.host_url).netloc
        ):
            return jsonify(
                {"error": "LOCAL_REVIEW_ONLY", "execution_status": "EXECUTION_NOT_IMPLEMENTED"}
            ), 403
        workflow_data, error = read_e2e_artifact(run_id, "workflow.json")
        if workflow_data is None:
            return jsonify({"error": error, "execution_status": "EXECUTION_NOT_IMPLEMENTED"}), 404
        store = ReviewStore(
            Path(app.config["E2E_OUTPUT_ROOT"]) / run_id,
            app.config.get("ACTION_REVIEWER", "local-owner"),
        )
        try:
            workflow = Workflow.model_validate(workflow_data)
            body = request.get_json(silent=True) if request.is_json else request.form.to_dict()
            if request.method == "POST":
                if not isinstance(body, dict):
                    raise ValueError("Request object required")
                operation = body.get("operation")
                allowed = {
                    "propose": {"operation", "step_id", "action_id", "target"},
                    "review": {
                        "operation",
                        "proposal_id",
                        "reviewer",
                        "decision",
                        "reason",
                        "expected_event_hash",
                        "ttl_seconds",
                    },
                }
                if (
                    not isinstance(operation, str)
                    or operation not in allowed
                    or set(body) - allowed[operation]
                ):
                    raise ValueError("Unknown operation or parameters")
                if operation == "propose":
                    action = ActionRequest(
                        run_id=run_id,
                        workflow_sha256=canonical_hash(workflow.model_dump(mode="json")),
                        step_id=body.get("step_id"),
                        action_id=body.get("action_id"),
                        parameters={"target": body.get("target")},
                    )
                    store.create(workflow, action)
                else:
                    # Revalidate current workflow/policy before accepting another decision.
                    inspect_action_readiness(store.run_dir, workflow, reviewer=store.reviewer)
                    ttl = body.get("ttl_seconds", 3600)
                    if not request.is_json and isinstance(ttl, str) and ttl.isdigit():
                        ttl = int(ttl)
                    store.decide(
                        body.get("proposal_id", ""),
                        reviewer=body.get("reviewer", ""),
                        decision=body.get("decision", ""),
                        reason=body.get("reason", ""),
                        expected_event_hash=body.get("expected_event_hash", ""),
                        ttl_seconds=ttl,
                    )
            # Reload from disk for both API and HTML; never use a session approval.
            result = inspect_action_readiness(
                store.run_dir,
                workflow,
                reviewer=store.reviewer,
                export=request.method == "POST",
            )
            if request.path.startswith("/demo/"):
                return render_template(
                    "action_reviews.html",
                    run_id=run_id,
                    workflow=workflow,
                    proposals=result["proposals"],
                    readiness=result["readiness"],
                )
            return jsonify(result)
        except ValidationError:
            return jsonify(
                {"error": "INVALID_REVIEW_INPUT", "execution_status": "EXECUTION_NOT_IMPLEMENTED"}
            ), 422
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            reason = (
                str(exc) if isinstance(exc, ValueError) else "REVIEW_STORAGE_OR_VALIDATION_FAILURE"
            )
            return jsonify({"error": reason, "execution_status": "EXECUTION_NOT_IMPLEMENTED"}), 409

    @app.post("/api/e2e/runs/<run_id>/approve")
    def api_approve_e2e_run(run_id: str) -> tuple[Any, int]:
        result, error = read_e2e_artifact(run_id, "run_metadata.json")
        if result is None:
            return jsonify({"error": error}), 404
        return jsonify(
            {
                "run_id": run_id,
                "status": "EXECUTION_NOT_IMPLEMENTED",
                "execution_status": "EXECUTION_NOT_IMPLEMENTED",
                "message": "No approved adapter maps model steps to lab actions; no execution was started.",
            }
        ), 409

    @app.route("/api/e2e/runs/<run_id>/mapping-reviews", methods=["GET", "POST"])
    def api_mapping_reviews(run_id: str) -> tuple[Any, int]:
        run_metadata, error = read_e2e_artifact(run_id, "run_metadata.json")
        if run_metadata is None:
            return jsonify({"error": error}), 404
        root = Path(app.config["E2E_OUTPUT_ROOT"]).resolve()
        run_dir = root / run_id
        try:
            if request.method == "GET":
                return jsonify({"events": list_review_events(run_dir, "mapping_reviews")}), 200
            body = request.get_json(silent=True)
            if not isinstance(body, dict):
                return jsonify({"error": "JSON object is required."}), 422
            mapping, mapping_error = read_e2e_artifact(run_id, "exploit_candidates.json")
            if mapping is None:
                return jsonify({"error": mapping_error}), 409
            result = record_mapping_review(
                run_dir,
                run_metadata,
                mapping,
                edb_id=str(body.get("edb_id", "")),
                decision=str(body.get("decision", "")),
                reviewer=str(body.get("reviewer", "")),
                rationale=str(body.get("rationale", "")),
            )
            return jsonify(result), 201
        except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
            return jsonify({"error": str(exc)}), 422

    @app.route("/api/e2e/runs/<run_id>/feedback", methods=["GET", "POST"])
    def api_e2e_feedback(run_id: str) -> tuple[Any, int]:
        run_metadata, error = read_e2e_artifact(run_id, "run_metadata.json")
        if run_metadata is None:
            return jsonify({"error": error}), 404
        root = Path(app.config["E2E_OUTPUT_ROOT"]).resolve()
        run_dir = root / run_id
        try:
            if request.method == "GET":
                return jsonify({"events": list_review_events(run_dir, "feedback")}), 200
            body = request.get_json(silent=True)
            if not isinstance(body, dict):
                return jsonify({"error": "JSON object is required."}), 422
            result = record_feedback(
                run_dir,
                run_metadata,
                status=str(body.get("status", "")),
                reviewer=str(body.get("reviewer", "")),
                rationale=str(body.get("rationale", "")),
                corrected_workflow=body.get("corrected_workflow"),
            )
            return jsonify(result), 201
        except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
            return jsonify({"error": str(exc)}), 422

    @app.get("/demo/runs/<run_id>")
    def demo_e2e_run(run_id: str) -> tuple[str, int] | str:
        result, error = read_e2e_artifact(run_id, "run_metadata.json")
        if result is None:
            return render_template(
                "e2e_run_result.html",
                result=None,
                error=error,
                demo_active="stage-2",
                live_generation_available=generator is not None,
            ), 404
        for key, filename in (
            ("workflow", "workflow.json"),
            ("exploit_mapping", "exploit_candidates.json"),
        ):
            value, artifact_error = read_e2e_artifact(run_id, filename)
            if value is None:
                return render_template(
                    "e2e_run_result.html",
                    result=None,
                    error=artifact_error,
                    demo_active="stage-2",
                    live_generation_available=generator is not None,
                ), 409
            result[key] = value
        return render_template(
            "e2e_run_result.html",
            result=result,
            error="",
            demo_active="stage-2",
            live_generation_available=generator is not None,
            mapping_reviews=list_review_events(
                Path(app.config["E2E_OUTPUT_ROOT"]) / run_id, "mapping_reviews"
            ),
            feedback_events=list_review_events(
                Path(app.config["E2E_OUTPUT_ROOT"]) / run_id, "feedback"
            ),
        )

    @app.post("/demo/runs/<run_id>/mapping-review")
    def demo_mapping_review(run_id: str) -> Any:
        run_metadata, error = read_e2e_artifact(run_id, "run_metadata.json")
        mapping, mapping_error = read_e2e_artifact(run_id, "exploit_candidates.json")
        if run_metadata is None or mapping is None:
            return jsonify({"error": error or mapping_error}), 404
        try:
            record_mapping_review(
                Path(app.config["E2E_OUTPUT_ROOT"]) / run_id,
                run_metadata,
                mapping,
                edb_id=request.form.get("edb_id", ""),
                decision=request.form.get("decision", ""),
                reviewer=request.form.get("reviewer", ""),
                rationale=request.form.get("rationale", ""),
            )
        except (OSError, ValueError, TypeError) as exc:
            return jsonify({"error": str(exc)}), 422
        return redirect(url_for("demo_e2e_run", run_id=run_id), code=303)

    @app.post("/demo/runs/<run_id>/feedback")
    def demo_run_feedback(run_id: str) -> Any:
        run_metadata, error = read_e2e_artifact(run_id, "run_metadata.json")
        if run_metadata is None:
            return jsonify({"error": error}), 404
        corrected = None
        if request.form.get("corrected_workflow_json", "").strip():
            try:
                corrected = json.loads(request.form["corrected_workflow_json"])
            except json.JSONDecodeError as exc:
                return jsonify({"error": f"corrected_workflow_json is invalid JSON: {exc}"}), 422
        try:
            record_feedback(
                Path(app.config["E2E_OUTPUT_ROOT"]) / run_id,
                run_metadata,
                status=request.form.get("status", ""),
                reviewer=request.form.get("reviewer", ""),
                rationale=request.form.get("rationale", ""),
                corrected_workflow=corrected,
            )
        except (OSError, ValueError, TypeError) as exc:
            return jsonify({"error": str(exc)}), 422
        return redirect(url_for("demo_e2e_run", run_id=run_id), code=303)

    @app.get("/demo/stage-3")
    def e2e_stage_3() -> str:
        return render_template(
            "e2e_stage_3.html",
            demo_active="stage-3",
            mapping=demo_mapping_context(),
        )

    @app.get("/demo/evidence")
    def e2e_evidence() -> tuple[str, int] | str:
        artifact, error = load_demo_artifact()
        return render_template(
            "e2e_evidence.html",
            demo_active="evidence",
            artifact=artifact,
            error=error,
        ), 503 if error else 200

    @app.get("/saved-inference/resume6-cve-2021-44228")
    def saved_inference() -> tuple[str, int] | str:
        return render_saved_inference()

    @app.post("/analyze")
    def analyze_form() -> str:
        raw_cve_id = request.form.get("cve_id", "").strip()
        raw_description = request.form.get("description", "").strip()
        cve_id = raw_cve_id.upper()
        result = analyze(cve_id, raw_description)
        return render_template(
            "index.html",
            result=result,
            error=result.get("error", ""),
            examples=examples,
            input_cve_id=raw_cve_id,
            input_description=raw_description,
        )

    @app.get("/api/analyze")
    def analyze_api() -> tuple[Any, int]:
        cve_id = request.args.get("cve_id", "").strip().upper()
        description = request.args.get("description", "").strip()
        result = analyze(cve_id, description)
        status = {
            "INVALID_CVE_ID": 422,
            "NOT_IN_LOCAL_DATASET": 404,
            "CVE_NOT_FOUND": 404,
            "SOURCE_UNAVAILABLE": 503,
            "INSUFFICIENT_DESCRIPTION": 422,
        }.get(result.get("error_code"), 400 if result.get("error") else 200)
        return jsonify(result), status

    @app.get("/health")
    def health() -> tuple[Any, int]:
        if not direct_mapper.metadata_available:
            direct_status = "METADATA_UNAVAILABLE"
        elif direct_mapper.data_error:
            direct_status = "DATA_ERROR"
        else:
            direct_status = "AVAILABLE"
        return jsonify(
            {
                "status": "ok",
                "dataset": str(root),
                "cves": len(dataset.cves),
                "capecs": len(dataset.capecs),
                "predictions": len(predictions),
                "technique_mappings": len(technique_map),
                "exploitdb_direct": direct_status,
                "exploitdb_semantic": semantic_status,
                "generator": generator_mode,
                "generator_available": generator is not None,
                "stage2_generator": app.config["STAGE2_GENERATOR_MODE"],
            }
        ), 200

    return app


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--checkpoint",
        default=None,
        help=(
            "Explicitly enable local T5 generation with a checkpoint directory "
            "(also $V2A_GUI_CHECKPOINT). Without --checkpoint or that variable the "
            "GUI runs in reference-only demo mode and never loads a checkpoint."
        ),
    )
    parser.add_argument(
        "--stage2-checkpoint",
        default=None,
        help=(
            "Optional Stage-2 T5 checkpoint directory for exploit-technique "
            "candidate suggestions (also $V2A_GUI_STAGE2_CHECKPOINT). "
            "Suggestions are labelled candidates, never verified mappings."
        ),
    )
    parser.add_argument(
        "--demo-benchmark",
        default=None,
        help=(
            "Override the T8 fixed test demo benchmark JSON. Defaults to "
            "evaluation/datasets/demo_t8_test.json; the main benchmark "
            "still takes precedence for duplicate CVE ids."
        ),
    )
    parser.add_argument(
        "--nvd-lookup",
        action="store_true",
        help=(
            "Allow live NVD API 2.0 lookups for CVE ids outside local data "
            "(also $V2A_ENABLE_NVD_LOOKUP=1). Disabled by default; network "
            "errors are reported, never replaced with fabricated metadata."
        ),
    )
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args(argv)
    app = create_app(
        checkpoint_path=args.checkpoint,
        stage2_checkpoint=args.stage2_checkpoint,
        demo_benchmark_path=args.demo_benchmark,
        enable_nvd_lookup=True if args.nvd_lookup else None,
    )
    app.run(host="127.0.0.1", port=args.port, debug=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
