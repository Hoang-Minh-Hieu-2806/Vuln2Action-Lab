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
import sys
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
    ids = {
        str(case.get("cve_id", "")).strip().upper()
        for case in cases
        if isinstance(case, dict)
    }
    ordered = [cve_id for cve_id in BENCHMARK_CVE_EXAMPLES if cve_id in ids]
    if not ordered:
        ordered = sorted(cve_id for cve_id in ids if cve_id.startswith("CVE-"))
    return ordered[:limit]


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

from flask import Flask, jsonify, render_template, request

from gui.saved_inference import (
    SAVED_INFERENCE_CVE,
    SavedInferenceArtifactError,
    load_saved_resume6_inference,
)
from vuln2action.connectors.catalog import parse_cpe
from vuln2action.connectors.cve_resolution import CveResolver
from vuln2action.connectors.nvd import NvdClient
from vuln2action.domain import EvidenceBundle
from vuln2action.exploitdb import DirectCveMapper, build_exploitdb_view, load_semantic_index
from vuln2action.generation.flow_dataset import PHASES, phase_steps
from vuln2action.mapping import (
    capec_sort_key,
    load_selection_dataset,
)
from vuln2action.mapping.shared_capec import (
    RANKING_METHODS,
    RelationshipCatalog,
    SharedCapecService,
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


def _load_exploitdb_semantic(path: Path) -> tuple[dict[str, list[dict[str, Any]]] | None, dict[str, Any], str]:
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
    ranking_method = capec_ranking_method or os.environ.get(
        "V2A_CAPEC_RANKING_METHOD", "flask_tfidf_legacy"
    ).strip()
    if ranking_method not in RANKING_METHODS:
        raise ValueError("capec_ranking_method must be one of: " + ", ".join(RANKING_METHODS))
    status_policy = capec_status_policy or os.environ.get(
        "V2A_CAPEC_STATUS_POLICY", "include_all"
    ).strip()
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
    use_nvd = (
        enable_nvd_lookup
        if enable_nvd_lookup is not None
        else os.environ.get("V2A_ENABLE_NVD_LOOKUP", "").strip().lower()
        in {"1", "true", "yes"}
    )
    resolver = CveResolver(
        reproduction_records=dataset.cves,
        reproduction_source_uri=(root / "cves.jsonl").as_posix(),
        benchmark_path=benchmark_file,
        nvd_client=nvd_client if nvd_client is not None else (
            NvdClient(timeout=10.0, max_retries=1) if use_nvd else None
        ),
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

    def analyze(cve_id: str, description: str) -> dict[str, Any]:
        resolution = resolver.resolve(cve_id) if cve_id else None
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
        selection_payload = selection.model_dump() if selection else {
            "status": "SOURCE_UNAVAILABLE",
            "message": "Canonical CAPEC XML relationship source is unavailable.",
            "ranking_method": ranking_method,
            "candidate_count": 0,
            "results": [],
            "source_provenance": {},
            "warnings": ["Relationship fallback to capec.json is disabled."],
            "limitations": [],
        }
        ranked_candidates = [row["capec_id"] for row in selection.results] if selection else []
        ranked_scores = {row["capec_id"]: row["score"] for row in selection.results} if selection else {}
        candidate_details = []
        for row in (selection.results[:12] if selection else []):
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
        if generator is not None:
            checkpoint_id = getattr(generator, "checkpoint", None)
            from vuln2action.domain import RetrievedContext
            from vuln2action.generation.t5 import checkpoint_provenance

            provenance = checkpoint_provenance(checkpoint_id)
            model_contexts = [
                RetrievedContext(
                    source=capec.capec_id,
                    text=f"{capec.name}: {capec.description}",
                    score=max(0.0, min(1.0, float(score))),
                    backend="gui-capec-selection",
                )
            ] if capec else []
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
        resolution_payload = resolution.model_dump() if resolution else {
            "status": "DESCRIPTION_ONLY",
            "provider": "user_input",
            "source_uri": "",
            "source_record_id": "",
            "source_snapshot": "",
            "cwe_source": "",
            "resolved_at": "",
            "message": "No CVE ID was supplied; the description is unverified user input.",
        }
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
                "status": selection_payload["status"] if selected_id else (
                    "SOURCE_UNAVAILABLE" if capec_service is None
                    else "MAPPING_UNAVAILABLE" if cve and not cwe_edges
                    else "PREDICTION_UNAVAILABLE"
                ),
                "kind": "indirect_cwe_to_capec_prediction" if cve else "description_similarity_prediction",
                "method": method,
                "source": selection_payload["source_provenance"].get("relationship_source", "unavailable"),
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
            ), 503
        return render_template(
            "saved_inference.html",
            artifact=artifact,
            error="",
            demo_active="stage-2",
        )

    @app.get("/demo/stage-2")
    def e2e_stage_2() -> tuple[str, int] | str:
        return render_saved_inference()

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
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args(argv)
    app = create_app(checkpoint_path=args.checkpoint)
    app.run(host="127.0.0.1", port=args.port, debug=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
