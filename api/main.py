"""Optional FastAPI application factory."""

from __future__ import annotations

try:
    from fastapi import FastAPI
except ImportError:  # FastAPI optional in Phase 1
    FastAPI = None  # type: ignore[assignment,misc]


def create_app():
    if FastAPI is None:
        raise RuntimeError("Install the optional API dependencies: pip install -e .[api]")
    import json
    import os
    from pathlib import Path

    from api.routes import analysis, cve, reproduction, results
    from vuln2action.config import load_settings
    from vuln2action.connectors.cve_resolution import CveResolver
    from vuln2action.connectors.nvd import NvdClient
    from vuln2action.connectors.samples import load_sample_cves
    from vuln2action.domain import CveRecord
    from vuln2action.exploitdb import DirectCveMapper, load_semantic_index
    from vuln2action.mapping.shared_capec import (
        RANKING_METHODS,
        RelationshipCatalog,
        SharedCapecService,
    )
    from vuln2action.utils.filesystem import read_jsonl

    application = FastAPI(title="Vuln2Action-Lab", version="0.2.0")
    application.state.settings = load_settings()
    repo_root = Path(__file__).resolve().parents[1]
    application.state.capec_ranking_method = os.environ.get(
        "V2A_CAPEC_RANKING_METHOD", "fastapi_tfidf_legacy"
    ).strip()
    if application.state.capec_ranking_method not in RANKING_METHODS:
        raise ValueError("V2A_CAPEC_RANKING_METHOD must be one of: " + ", ".join(RANKING_METHODS))
    capec_xml = repo_root / "data" / "raw" / "capec" / "capec_latest.xml"
    application.state.capec_service_error = ""
    try:
        application.state.capec_status_policy = os.environ.get(
            "V2A_CAPEC_STATUS_POLICY", "include_all"
        ).strip()
        application.state.capec_service = SharedCapecService(
            RelationshipCatalog.load(capec_xml),
            status_policy=application.state.capec_status_policy,
        )
    except (OSError, ValueError) as exc:
        application.state.capec_service = None
        application.state.capec_service_error = str(exc)
    reproduction_file = repo_root / "data" / "processed" / "reproduction" / "cves.jsonl"
    if reproduction_file.is_file():
        reproduction_records = {
            record.cve_id: record
            for record in (CveRecord.model_validate(row) for row in read_jsonl(reproduction_file))
        }
        reproduction_source = "data/processed/reproduction/cves.jsonl"
    else:
        reproduction_records = {record.cve_id: record for record in load_sample_cves()}
        reproduction_source = "data/samples/sample_cves.json"
    enable_nvd = os.environ.get("V2A_ENABLE_NVD_LOOKUP", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    exploitdb_metadata_path = repo_root / "data" / "external" / "exploitdb" / "metadata.jsonl"
    exploitdb_semantic_path = (
        repo_root / "data" / "processed" / "exploitdb_mapping" / "technique_edb_word2vec.jsonl"
    )
    application.state.exploitdb_direct_mapper = DirectCveMapper.from_jsonl(exploitdb_metadata_path)
    (
        application.state.exploitdb_semantic_index,
        application.state.exploitdb_semantic_config,
        application.state.exploitdb_semantic_status,
    ) = load_semantic_index(exploitdb_semantic_path)
    capec_path = repo_root / "data" / "processed" / "reproduction" / "capec.json"
    application.state.exploitdb_capec_techniques = {}
    if capec_path.is_file():
        try:
            capec_rows = json.loads(capec_path.read_text(encoding="utf-8"))
            application.state.exploitdb_capec_techniques = {
                str(row.get("capec_id") or ""): sorted(
                    {
                        str(technique).strip()
                        for step in row.get("execution_flow", [])
                        for technique in step.get("techniques", [])
                        if str(technique).strip()
                    }
                )
                for row in capec_rows
                if row.get("capec_id")
            }
        except (OSError, ValueError, TypeError, AttributeError):
            application.state.exploitdb_capec_techniques = {}
    application.state.cve_resolver = CveResolver(
        reproduction_records=reproduction_records,
        reproduction_source_uri=reproduction_source,
        benchmark_path=repo_root / "evaluation" / "datasets" / "retrieval_benchmark.json",
        nvd_client=NvdClient(timeout=10.0, max_retries=1) if enable_nvd else None,
        enable_nvd=enable_nvd,
    )
    application.include_router(cve.router)
    application.include_router(analysis.router)
    application.include_router(reproduction.router)
    application.include_router(results.router)
    return application


if FastAPI is not None:
    app = create_app()
else:
    app = None  # type: ignore[assignment]
