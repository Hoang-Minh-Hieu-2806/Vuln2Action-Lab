"""Retrieval and generation stage without execution."""

from pydantic import BaseModel, ConfigDict

from vuln2action.domain import CveRecord, RetrievedContext, Workflow
from vuln2action.generation import GenerationProvider, get_generator
from vuln2action.mapping.shared_capec import RelationshipCatalog, SharedCapecService
from vuln2action.retrieval.capec import CapecMapping, default_capec_index, map_cve_to_capec
from vuln2action.retrieval.ranker import build_contexts_for_cve


class AnalysisOutcome(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cve: CveRecord
    contexts: list[RetrievedContext]
    workflow: Workflow
    provider: str
    capec: CapecMapping | None = None
    capec_note: str = ""
    capec_selection: dict[str, object] | None = None


def _resolve_capec_full(
    cve: CveRecord,
    method: str = "tfidf",
    service: SharedCapecService | None = None,
) -> tuple[CapecMapping | None, str, dict[str, object] | None]:
    """Map a CVE to a CAPEC pattern, degrading gracefully when unsupported.

    The CAPEC snapshot is an opt-in download (``data/raw/capec``), so a missing
    catalog or an absent ``gensim`` install must not break the offline pipeline.
    Instead of failing, the reason is returned so a report can state plainly that
    no CAPEC mapping was produced and why.
    """
    if not method:
        return None, "CAPEC mapping disabled", None
    try:
        active_service = service or SharedCapecService(RelationshipCatalog.load())
    except (FileNotFoundError, OSError, ValueError):
        return None, "CAPEC relationship source unavailable", None
    method_aliases = {
        "tfidf": "fastapi_tfidf_legacy",
        "flask_tfidf_legacy": "flask_tfidf_legacy",
        "fastapi_tfidf_legacy": "fastapi_tfidf_legacy",
        "direct_relationship": "direct_relationship",
        "unified_tfidf": "unified_tfidf",
    }
    selected_method = method_aliases.get(method)
    if not selected_method:
        if method == "word2vec":
            try:
                index = default_capec_index()
                mapping = map_cve_to_capec(
                    cve.cve_id, cve.description, cve.cwe, method=method, index=index
                )
            except (FileNotFoundError, RuntimeError) as exc:
                return None, str(exc), None
            return (mapping, "", None) if mapping else (None, "no CAPEC candidates", None)
        raise ValueError(f"Unknown CAPEC ranking method: {method!r}")
    selection = active_service.select_for_cwes(cve.cwe, cve.description, method=selected_method)
    payload = selection.model_dump()
    if not cve.cwe:
        return None, "no CWE assigned to this CVE, so no CAPEC candidates exist", payload
    if not selection.results:
        return None, f"no CAPEC candidates found for {', '.join(cve.cwe)}", payload
    ranked = [(str(row["capec_id"]), float(row["score"])) for row in selection.results]
    chosen = selection.results[0]
    if selected_method != "direct_relationship" and float(chosen["score"]) <= 0.0:
        return None, "no positive description similarity was found", payload
    old_method = "tfidf" if method in {"tfidf", "fastapi_tfidf_legacy"} else selected_method
    mapping = CapecMapping(
        cve_id=cve.cve_id,
        method=old_method,
        source=str(selection.source_provenance.get("source_path", "")),
        capec_id=str(chosen["capec_id"]),
        score=float(chosen["score"]),
        candidates=active_service.candidates_for_cwes(cve.cwe),
        ranked=ranked,
    )
    return mapping, "", payload


def resolve_capec(
    cve: CveRecord,
    method: str = "tfidf",
    service: SharedCapecService | None = None,
) -> tuple[CapecMapping | None, str]:
    """Backward-compatible two-field resolver interface."""
    mapping, note, _ = _resolve_capec_full(cve, method=method, service=service)
    return mapping, note


def analyze_cve(
    cve: CveRecord,
    provider: str = "rule_based",
    top_k: int = 3,
    backend: str = "semantic",
    capec_method: str = "tfidf",
    capec_service: SharedCapecService | None = None,
    generator_override: GenerationProvider | None = None,
) -> AnalysisOutcome:
    generator = generator_override or get_generator(provider)
    contexts = build_contexts_for_cve(cve, top_k=top_k, backend=backend)
    workflow = generator.generate(cve, contexts)
    capec, capec_note, capec_selection = _resolve_capec_full(
        cve, method=capec_method, service=capec_service
    )
    return AnalysisOutcome(
        cve=cve,
        contexts=contexts,
        workflow=workflow,
        provider=generator.name,
        capec=capec,
        capec_note=capec_note,
        capec_selection=capec_selection,
    )
