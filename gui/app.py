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

from vuln2action.domain import EvidenceBundle
from vuln2action.generation.flow_dataset import PHASES, phase_steps
from vuln2action.mapping import (
    TfidfCapecSelector,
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

    def analyze(cve_id: str, description: str) -> dict[str, Any]:
        cve = dataset.cves.get(cve_id)
        if cve_id and cve is None:
            return {"error": f"unknown CVE in the local reproduction dataset: {cve_id}"}
        if cve is not None:
            description = cve.description
        if not description.strip():
            return {"error": "provide a CVE id or a vulnerability description"}
        candidate_ids = dataset.candidates.get(cve_id, ()) if cve_id else ()
        method = "TF-IDF"
        selected_id = None
        score = 0.0
        if cve_id and cve_id in predictions:
            selected_id = predictions[cve_id]["selected_capec_id"]
            score = float(predictions[cve_id].get("score", 0.0))
            method = "precomputed Word2Vec"
        elif candidate_ids:
            selected_id, score = fallback_selector.select(description, candidate_ids)
        else:
            selected_id, score = fallback_selector.select(description, dataset.capecs)
            method = "TF-IDF over all CAPECs"
        capec = dataset.capecs.get(selected_id) if selected_id else None
        if capec is None:
            return {"error": "no CAPEC could be selected for this input"}
        candidate_details = []
        for candidate_id in sorted(candidate_ids or dataset.capecs)[:12]:
            candidate = dataset.capecs.get(candidate_id)
            if candidate is not None:
                candidate_details.append({"capec_id": candidate_id, "name": candidate.name})
        reference_flow = _flow_view(capec, technique_map)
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
            ]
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
                        context_sources=[capec.capec_id],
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
                        context_sources=[capec.capec_id],
                    )
            except Exception:  # noqa: BLE001 - the read-only GUI must stay available
                generation = build_generation_view(
                    provider="t5",
                    status="failed",
                    checkpoint_id=provenance["checkpoint_id"],
                    checkpoint_sha256=provenance["sha256"],
                    provenance_status=provenance["status"],
                    input_protocol="CVE description only (Stage 1 training input)",
                    context_sources=[capec.capec_id],
                    reason="T5 generation failed; the checkpoint could not be loaded or generation did not complete.",
                )
        response = {
            "cve_id": cve_id or "(description input)",
            "description": description,
            "method": method,
            "selected_capec_id": capec.capec_id,
            "selected_capec_name": capec.name,
            "selected_capec_description": capec.description,
            "score": score,
            "flow": reference_flow,
            "reference_flow": reference_flow,
            "generated_flow": generation["generated_flow"],
            "generation_status": generation,
            "candidates": candidate_details,
            "has_technique_mapping": bool(technique_map),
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
        status = 400 if result.get("error") else 200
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
