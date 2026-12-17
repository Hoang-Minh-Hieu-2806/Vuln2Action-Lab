"""Local Flask GUI for CVE -> CAPEC -> execution flow inspection.

The GUI is read-only: it loads local dataset tables, runs lexical/semantic
selection, and displays CAPEC/ExploitDB descriptions. It never executes exploit
code. Bind it to 127.0.0.1 only.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[1]
for _entry in (_ROOT, _ROOT / "src"):
    if str(_entry) not in sys.path:
        sys.path.insert(0, str(_entry))

DEFAULT_T5_CHECKPOINT = (
    _ROOT
    / "data"
    / "external"
    / "stage1_ttalgies"
    / "t5_stage1_paper_target_fp32"
    / "checkpoint-3465"
)

from flask import Flask, jsonify, render_template, request

from vuln2action.connectors.catalog import parse_cpe
from vuln2action.connectors.cve_resolution import CveResolver
from vuln2action.connectors.nvd import NvdClient
from vuln2action.connectors.samples import load_sample_cves
from vuln2action.domain import EvidenceBundle
from vuln2action.exploitdb import DirectCveMapper, build_exploitdb_view, load_semantic_index
from vuln2action.generation.flow_dataset import PHASES, phase_steps
from vuln2action.mapping import (
    TfidfCapecSelector,
    capec_sort_key,
    load_selection_dataset,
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


def _load_candidate_cwes(path: Path) -> dict[str, dict[str, set[str]]]:
    evidence: dict[str, dict[str, set[str]]] = {}
    if not path.is_file():
        return evidence
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            row = json.loads(line)
            cve_id = str(row.get("cve_id", ""))
            cwe_id = str(row.get("cwe_id", ""))
            if not cwe_id:
                continue
            for capec_id in row.get("candidate_capec_ids") or []:
                evidence.setdefault(cve_id, {}).setdefault(capec_id, set()).add(cwe_id)
    return evidence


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
    sample_cves_path: str | Path | None = None,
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
    candidate_cwes = _load_candidate_cwes(root / "cve_capec_candidates.jsonl")
    benchmark_file = (
        Path(benchmark_path)
        if benchmark_path is not None
        else _ROOT / "evaluation" / "datasets" / "retrieval_benchmark.json"
    )
    sample_file = (
        Path(sample_cves_path)
        if sample_cves_path is not None
        else _ROOT / "data" / "samples" / "sample_cves.json"
    )
    sample_records = (
        {record.cve_id: record for record in load_sample_cves(sample_file)}
        if sample_file.is_file()
        else {}
    )
    use_nvd = (
        enable_nvd_lookup
        if enable_nvd_lookup is not None
        else os.environ.get("V2A_ENABLE_NVD_LOOKUP", "").strip().lower() in {"1", "true", "yes"}
    )
    resolver = CveResolver(
        reproduction_records=dataset.cves,
        reproduction_source_uri=(root / "cves.jsonl").as_posix(),
        sample_records=sample_records,
        sample_source_uri=sample_file.as_posix(),
        benchmark_path=benchmark_file,
        nvd_client=nvd_client
        if nvd_client is not None
        else (NvdClient(timeout=10.0, max_retries=1) if use_nvd else None),
        enable_nvd=use_nvd,
    )

    if generator is None:
        requested = checkpoint_path or os.environ.get("V2A_GUI_CHECKPOINT")
        candidate = Path(requested) if requested else DEFAULT_T5_CHECKPOINT
        if candidate.is_file():
            candidate = candidate.parent
        if candidate.is_dir() and (candidate / "model.safetensors").is_file():
            try:
                from vuln2action.generation.t5 import T5Generator
            except ImportError:
                pass
            else:
                generator = T5Generator(checkpoint=candidate)

    fallback_selector = TfidfCapecSelector(dataset.capecs)

    app = Flask(__name__, template_folder=str(Path(__file__).parent / "templates"))
    app.config["DATASET_DIR"] = str(root)
    app.config["PREDICTIONS_FILE"] = str(predictions_file)
    app.config["TECHNIQUE_MAP_FILE"] = str(technique_file)
    app.config["EXPLOITDB_DIRECT_MAPPER"] = direct_mapper
    app.config["EXPLOITDB_SEMANTIC_INDEX"] = semantic_index
    app.config["EXPLOITDB_SEMANTIC_STATUS"] = semantic_status
    app.config["CVE_RESOLVER"] = resolver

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
        cwe_edges: dict[str, set[str]] = {}
        cwe_edge_sources: dict[str, dict[str, set[str]]] = {}
        for capec_id, capec_record in dataset.capecs.items():
            for cwe_id in cve.cwe if cve else ():
                if cwe_id in capec_record.related_cwe_ids:
                    cwe_edges.setdefault(capec_id, set()).add(cwe_id)
                    cwe_edge_sources.setdefault(capec_id, {}).setdefault(cwe_id, set()).add(
                        "CAPEC related_cwe_ids"
                    )
        row_edges = candidate_cwes.get(cve_id, {}) if cve_id else {}
        for capec_id, cwe_ids in row_edges.items():
            cwe_edges.setdefault(capec_id, set()).update(cwe_ids)
            for cwe_id in cwe_ids:
                cwe_edge_sources.setdefault(capec_id, {}).setdefault(cwe_id, set()).add(
                    "cve_capec_candidates.jsonl"
                )

        if cve:
            candidate_ids = tuple(sorted(cwe_edges, key=capec_sort_key))
        else:
            candidate_ids = tuple(dataset.capecs)
        ranked_scores = fallback_selector.scores(description, candidate_ids)
        ranked_candidates = sorted(
            ranked_scores,
            key=lambda candidate_id: (
                -ranked_scores[candidate_id],
                capec_sort_key(candidate_id),
            ),
        )
        positive_candidates = [
            candidate_id for candidate_id in ranked_candidates if ranked_scores[candidate_id] > 0
        ]
        selected_id = positive_candidates[0] if positive_candidates else None
        score = ranked_scores.get(selected_id, 0.0) if selected_id else 0.0
        method = (
            "TF-IDF over CWE→CAPEC candidates"
            if cve and candidate_ids
            else "unavailable"
            if cve
            else "TF-IDF over all CAPECs (description-only prediction)"
        )
        predicted = predictions.get(cve_id, {}) if cve_id else {}
        predicted_id = predicted.get("selected_capec_id")
        if predicted_id in candidate_ids:
            selected_id = predicted_id
            score = float(predicted.get("score", 0.0))
            method = "precomputed Word2Vec"
        capec = dataset.capecs.get(selected_id) if selected_id else None
        candidate_details = []
        for candidate_id in ranked_candidates[:12]:
            candidate = dataset.capecs.get(candidate_id)
            if candidate is not None:
                candidate_details.append(
                    {
                        "capec_id": candidate_id,
                        "name": candidate.name,
                        "score": ranked_scores[candidate_id],
                        "cwe_ids": sorted(cwe_edges.get(candidate_id, set())),
                        "evidence_sources": sorted(
                            {
                                source
                                for sources in cwe_edge_sources.get(candidate_id, {}).values()
                                for source in sources
                            }
                        ),
                    }
                )
        reference_flow = _flow_view(capec, technique_map) if capec else []
        code_provenance = []
        seen_code: set[tuple[str, str]] = set()
        for phase in reference_flow:
            for step in phase["steps"]:
                for item in step.get("exploit_code", []):
                    identity = (item["exploit_id"], item["source_url"])
                    if identity in seen_code:
                        continue
                    seen_code.add(identity)
                    match = technique_map.get(item["technique"], {})
                    code_provenance.append(
                        {
                            "exploit_id": item["exploit_id"],
                            "sha256": match.get("exploit_code_sha256", ""),
                            "source_url": item["source_url"],
                            "snippet": item["snippet"],
                        }
                    )
        generation = build_generation_view(
            provider="unavailable",
            status="unavailable",
            reason=(
                "T5 checkpoint and generated-flow wiring are not available in this "
                "read-only GUI. Only the CAPEC reference flow is shown."
            ),
            reference_is_sample=not bool(cve_id)
            or (resolution is not None and resolution.provider == "local_sample_fixture"),
        )
        if generator is not None:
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
            except Exception:  # noqa: BLE001 - the read-only GUI must stay available
                generation = build_generation_view(
                    provider="t5",
                    status="failed",
                    checkpoint_id=provenance["checkpoint_id"],
                    checkpoint_sha256=provenance["sha256"],
                    provenance_status=provenance["status"],
                    input_protocol="CVE description only (Stage 1 training input)",
                    context_sources=[capec.capec_id] if capec else [],
                    reason="T5 generation failed; the checkpoint could not be loaded or generation did not complete.",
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
        response = {
            "cve_id": cve_id or "(description input)",
            "description": description,
            "resolution": resolution.model_dump()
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
            },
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
                "status": "MAPPING_UNAVAILABLE"
                if cve and not cwe_edges
                else ("PREDICTION_UNAVAILABLE" if not selected_id else "AVAILABLE"),
                "kind": "indirect_cwe_to_capec_prediction"
                if cve
                else "description_similarity_prediction",
                "method": method,
                "source": (
                    "CVE-keyed candidate rows and CAPEC related CWE catalogue"
                    if cve and row_edges
                    else "CAPEC related_cwe_ids in local catalog"
                    if cve
                    else "local CAPEC catalogue"
                ),
                "evidence": [
                    {
                        "capec_id": capec_id,
                        "cwe_ids": sorted(cwe_ids),
                        "sources": sorted(
                            {
                                source
                                for sources in cwe_edge_sources[capec_id].values()
                                for source in sources
                            }
                        ),
                    }
                    for capec_id, cwe_ids in sorted(
                        cwe_edges.items(), key=lambda item: capec_sort_key(item[0])
                    )
                ],
                "selected_capec_id": selected_id,
                "score": score,
                "candidate_ranking_method": (
                    "TF-IDF similarity over the displayed candidate set"
                    if candidate_ids
                    else "unavailable"
                ),
                "message": (
                    "No CWE→CAPEC relation is available in the local catalog."
                    if cve and not cwe_edges
                    else "No positive description similarity was found."
                    if not selected_id
                    else "CAPEC is a scored prediction from CWE-linked candidates, not CVE→CAPEC ground truth."
                    if cve
                    else "CAPEC is a description-only similarity prediction."
                ),
            },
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

    @app.get("/")
    def index() -> str:
        examples = sorted(dataset.splits.get("train", []))[:8]
        return render_template("index.html", result=None, error="", examples=examples)

    @app.post("/analyze")
    def analyze_form() -> str:
        cve_id = request.form.get("cve_id", "").strip().upper()
        description = request.form.get("description", "").strip()
        result = analyze(cve_id, description)
        examples = sorted(dataset.splits.get("train", []))[:8]
        return render_template(
            "index.html",
            result=result,
            error=result.get("error", ""),
            examples=examples,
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
        return jsonify(
            {
                "status": "ok",
                "dataset": str(root),
                "cves": len(dataset.cves),
                "capecs": len(dataset.capecs),
                "predictions": len(predictions),
                "technique_mappings": len(technique_map),
            }
        ), 200

    return app


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--checkpoint",
        default=None,
        help=(
            "Local T5 checkpoint directory. Defaults to $V2A_GUI_CHECKPOINT. "
            "Without either, the GUI stays read-only/reference-only."
        ),
    )
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args(argv)
    app = create_app(checkpoint_path=args.checkpoint)
    app.run(host="127.0.0.1", port=args.port, debug=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
