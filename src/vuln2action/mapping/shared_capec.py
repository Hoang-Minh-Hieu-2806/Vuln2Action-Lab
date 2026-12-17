"""Shared CAPEC relationship resolution and named ranking strategies.

MITRE CAPEC XML is the sole relationship provider. Other local catalogs may
provide display fields and execution flows, but never introduce CWE-CAPEC edges.
"""

from __future__ import annotations

import hashlib
import math
import re
import unicodedata
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from vuln2action.domain import CapecRecord
from vuln2action.mapping.tfidf import TfidfCapecSelector
from vuln2action.retrieval.capec import (
    CapecDocument,
    build_capec_index,
    rank_candidates,
)
from vuln2action.retrieval.text import STOPWORDS, split_camel_case, tokenize
from vuln2action.utils.cwe import normalize_cwe_id
from vuln2action.utils.filesystem import repo_path

CAPEC_XML = ("data", "raw", "capec", "capec_latest.xml")
_CAPEC = re.compile(r"^(?:CAPEC-)?(\d+)$", re.IGNORECASE)
RANKING_METHODS = (
    "flask_tfidf_legacy",
    "fastapi_tfidf_legacy",
    "direct_relationship",
    "unified_tfidf",
)


def normalize_capec_id(value: str) -> str | None:
    match = _CAPEC.fullmatch((value or "").strip())
    return f"CAPEC-{int(match.group(1))}" if match else None


@dataclass(frozen=True)
class CapecRelationship:
    cwe_id: str
    capec_id: str
    relationship_source: str = "MITRE CAPEC XML Related_Weakness"
    relationship_type: str = "Related_Weakness"
    source_record: str = ""


@dataclass(frozen=True)
class RelationshipCatalog:
    relationships: tuple[CapecRelationship, ...]
    capec_records: Mapping[str, CapecRecord]
    capec_statuses: Mapping[str, str]
    cwe_ids: frozenset[str]
    source_path: str
    source_sha256: str
    source_version: str
    source_date: str
    cwe_catalog_path: str
    cwe_catalog_sha256: str
    cwe_catalog_available: bool
    duplicate_count: int = 0
    missing_capec_references: tuple[str, ...] = ()
    missing_cwe_references: tuple[str, ...] = ()

    @classmethod
    def load(
        cls,
        path: str | Path | None = None,
        *,
        cwe_catalog_path: str | Path | None = None,
    ) -> RelationshipCatalog:
        source = Path(path) if path is not None else repo_path(*CAPEC_XML)
        raw = source.read_bytes()
        try:
            root = ElementTree.fromstring(raw)
        except ElementTree.ParseError as exc:
            raise ValueError(f"CAPEC XML parse failed: {source}") from exc
        for element in root.iter():
            if isinstance(element.tag, str) and "}" in element.tag:
                element.tag = element.tag.rsplit("}", 1)[1]
        if root.tag != "Attack_Pattern_Catalog":
            raise ValueError("Invalid CAPEC XML structure")
        records: dict[str, CapecRecord] = {}
        statuses: dict[str, str] = {}
        edges: list[CapecRelationship] = []
        seen: set[tuple[str, str]] = set()
        duplicates = 0
        for attack in root.iter("Attack_Pattern"):
            capec_id = normalize_capec_id(attack.get("ID") or "")
            if not capec_id:
                raise ValueError("Invalid CAPEC identifier in source")
            if capec_id in records:
                raise ValueError("Duplicate CAPEC identifier in source")
            name = (attack.get("Name") or "").strip()
            description = " ".join((attack.findtext("Description") or "").split())
            status = (attack.get("Status") or "UNKNOWN").strip()
            record = CapecRecord(
                capec_id=capec_id,
                name=name,
                description=description,
                abstraction=(attack.get("Abstraction") or "").strip(),
                related_cwe_ids=[],
                execution_flow=[],
            )
            records.setdefault(capec_id, record)
            for relation in attack.findall(".//Related_Weakness"):
                cwe_id = normalize_cwe_id(relation.get("CWE_ID") or "")
                if not cwe_id:
                    raise ValueError("Invalid CWE reference in source")
                pair = (cwe_id, capec_id)
                if pair in seen:
                    duplicates += 1
                    continue
                seen.add(pair)
                edges.append(
                    CapecRelationship(
                        cwe_id=cwe_id,
                        capec_id=capec_id,
                        source_record=f"Attack_Pattern:{attack.get('ID')}",
                    )
                )
                prior = records[capec_id]
                if cwe_id not in prior.related_cwe_ids:
                    records[capec_id] = prior.model_copy(
                        update={
                            "related_cwe_ids": [*prior.related_cwe_ids, cwe_id],
                        }
                    )
            # Status is stored separately as dynamic metadata to preserve the
            # existing CapecRecord contract and its serialized datasets.
            statuses.setdefault(capec_id, status)
        if not records:
            raise ValueError("Empty CAPEC catalog")
        cwe_ids: set[str] = set()
        cwe_source = (
            Path(cwe_catalog_path)
            if cwe_catalog_path
            else repo_path("data", "raw", "cwe", "cwec_latest.xml")
        )
        cwe_raw = cwe_source.read_bytes() if cwe_source.is_file() else b""
        if cwe_source.is_file() and not cwe_raw:
            raise ValueError("Empty CWE catalog")
        if cwe_raw:
            try:
                cwe_root = ElementTree.fromstring(cwe_raw)
            except ElementTree.ParseError as exc:
                raise ValueError(f"CWE XML parse failed: {cwe_source}") from exc
            for element in cwe_root.iter():
                if isinstance(element.tag, str) and "}" in element.tag:
                    element.tag = element.tag.rsplit("}", 1)[1]
            if cwe_root.tag != "Weakness_Catalog":
                raise ValueError("Invalid CWE XML structure")
            for node in cwe_root.iter("Weakness"):
                normalized = normalize_cwe_id(node.get("ID") or "")
                if normalized is None:
                    raise ValueError("Invalid CWE identifier in catalog")
                cwe_ids.add(normalized)
        if cwe_raw and not cwe_ids:
            raise ValueError("Empty or invalid CWE catalog")
        referenced_cwe = {edge.cwe_id for edge in edges}
        if cwe_raw and referenced_cwe - cwe_ids:
            raise ValueError("CWE references absent from catalog")
        referenced_capec = {edge.capec_id for edge in edges}
        return cls(
            relationships=tuple(sorted(edges, key=lambda edge: (edge.cwe_id, edge.capec_id))),
            capec_records=records,
            capec_statuses=statuses,
            cwe_ids=frozenset(cwe_ids),
            source_path=_safe_source_label(source),
            source_sha256=hashlib.sha256(raw).hexdigest(),
            source_version=root.get("Version", "UNKNOWN"),
            source_date=root.get("Date", "UNKNOWN"),
            cwe_catalog_path=_safe_source_label(cwe_source) if cwe_raw else "unavailable",
            cwe_catalog_sha256=hashlib.sha256(cwe_raw).hexdigest() if cwe_raw else "",
            cwe_catalog_available=bool(cwe_raw),
            duplicate_count=duplicates,
            missing_capec_references=tuple(sorted(referenced_capec - records.keys())),
            missing_cwe_references=tuple(sorted(referenced_cwe - cwe_ids)) if cwe_ids else (),
        )

    @property
    def provenance(self) -> dict[str, Any]:
        return {
            "relationship_source": "MITRE CAPEC XML Related_Weakness",
            "source_path": self.source_path,
            "source_sha256": self.source_sha256,
            "source_version": self.source_version,
            "source_date": self.source_date,
            "cwe_catalog_path": self.cwe_catalog_path,
            "cwe_catalog_sha256": self.cwe_catalog_sha256,
            "cwe_catalog_available": self.cwe_catalog_available,
            "relationship_count": len(self.relationships),
            "duplicate_relationship_count": self.duplicate_count,
        }


@dataclass(frozen=True)
class CapecSelection:
    status: str
    message: str
    ranking_method: str
    candidate_count: int
    results: tuple[dict[str, Any], ...]
    source_provenance: Mapping[str, Any]
    warnings: tuple[str, ...] = ()
    limitations: tuple[str, ...] = (
        "CWE-to-CAPEC relationships do not establish a CVE-to-CAPEC ground truth.",
        "Similarity scores are ranking scores, not probabilities or exploit validation.",
    )

    def model_dump(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "message": self.message,
            "ranking_method": self.ranking_method,
            "candidate_count": self.candidate_count,
            "results": [dict(row) for row in self.results],
            "source_provenance": dict(self.source_provenance),
            "warnings": list(self.warnings),
            "limitations": list(self.limitations),
        }


class SharedCapecService:
    """Generate candidates once from XML relationships and apply named rankers."""

    def __init__(
        self,
        catalog: RelationshipCatalog,
        display_records: Mapping[str, CapecRecord] | None = None,
        *,
        status_policy: str = "include_all",
    ) -> None:
        if status_policy not in {"include_all", "exclude_deprecated_obsolete"}:
            raise ValueError(f"Unsupported CAPEC status policy: {status_policy}")
        if not catalog.capec_records:
            raise ValueError("Missing CAPEC metadata catalog")
        if any(edge.capec_id not in catalog.capec_records for edge in catalog.relationships):
            raise ValueError("CAPEC relationship references missing metadata")
        self.catalog = catalog
        self.status_policy = status_policy
        self.records = dict(catalog.capec_records)
        if display_records:
            for capec_id, display in display_records.items():
                canonical = self.records.get(capec_id)
                if canonical:
                    self.records[capec_id] = canonical.model_copy(
                        update={
                            "execution_flow": display.execution_flow,
                        }
                    )
        by_cwe: dict[str, set[str]] = defaultdict(set)
        edges_by_capec: dict[str, set[str]] = defaultdict(set)
        for edge in catalog.relationships:
            by_cwe[edge.cwe_id].add(edge.capec_id)
            edges_by_capec[edge.capec_id].add(edge.cwe_id)
        self.by_cwe = {
            key: tuple(sorted(value, key=_capec_sort_key)) for key, value in by_cwe.items()
        }
        self.edges_by_capec = edges_by_capec
        self.fastapi_index = build_capec_index(
            [
                CapecDocument(
                    capec_id=key,
                    name=" ".join(record.name.split()),
                    description=record.description,
                    cwe_ids=record.related_cwe_ids,
                )
                for key, record in self.records.items()
            ],
            source=catalog.source_path,
        )
        try:
            self.flask_selector = TfidfCapecSelector(self.records)
        except ValueError as exc:
            if "empty vocabulary" not in str(exc):
                raise
            self.flask_selector = None
        self._unified = _UnifiedTfidf(self.records)

    def select_for_cwes(
        self,
        cwe_ids: Iterable[str] | None,
        description: str = "",
        *,
        method: str = "direct_relationship",
        top_k: int | None = None,
        status_policy: str | None = None,
        include_unrelated: bool = False,
    ) -> CapecSelection:
        if method not in RANKING_METHODS:
            raise ValueError(f"Unknown CAPEC ranking method: {method}")
        policy = self._effective_status_policy(status_policy)
        cwe_ids = list(cwe_ids or [])
        normalized = sorted({item for raw in (cwe_ids or []) if (item := normalize_cwe_id(raw))})
        raw_invalid = [raw for raw in (cwe_ids or []) if normalize_cwe_id(raw) is None]
        candidate_ids = self._candidate_ids(normalized, policy, include_unrelated)
        scores = self._scores(method, description, normalized, candidate_ids)
        nonfinite = [cid for cid, value in scores.items() if not math.isfinite(value)]
        scores = {cid: value if math.isfinite(value) else 0.0 for cid, value in scores.items()}
        ranked = sorted(
            candidate_ids,
            key=lambda cid: (-scores.get(cid, 0.0), _method_tie_key(method, cid)),
        )
        if top_k is not None:
            if top_k < 0:
                raise ValueError("top_k must be non-negative")
            ranked = ranked[:top_k]
        results = tuple(
            self._result(cid, idx, scores.get(cid, 0.0), method, normalized)
            for idx, cid in enumerate(ranked, start=1)
        )
        warnings = []
        if nonfinite:
            warnings.append(f"Nonfinite ranking scores replaced with zero: {sorted(nonfinite)}")
        if raw_invalid:
            warnings.append(f"Ignored invalid CWE identifiers: {raw_invalid}")
        unknown = [cwe for cwe in normalized if cwe not in self.by_cwe]
        if unknown:
            warnings.append(f"No CAPEC relationship is present for: {unknown}")
        if not self.catalog.cwe_catalog_available:
            warnings.append("CWE XML is unavailable; CWE reference integrity could not be checked.")
        if policy != "include_all":
            warnings.append(f"CAPEC status policy applied: {policy}")
        return CapecSelection(
            status="AVAILABLE" if candidate_ids else "MAPPING_UNAVAILABLE",
            message=(
                "CWE-linked CAPEC candidates ranked."
                if candidate_ids
                else "No CWE-to-CAPEC relationship candidates are available."
            ),
            ranking_method=method,
            candidate_count=len(candidate_ids),
            results=results,
            source_provenance={**self.catalog.provenance, "status_policy": policy},
            warnings=tuple(warnings),
        )

    def status_for(self, capec_id: str) -> str:
        return self.catalog.capec_statuses.get(capec_id, "UNKNOWN")

    def candidates_for_cwes(
        self,
        cwe_ids: Iterable[str] | None,
        *,
        status_policy: str | None = None,
    ) -> list[str]:
        """Return the canonical, policy-filtered relationship pool in legacy order."""
        policy = self._effective_status_policy(status_policy)
        normalized = sorted({item for raw in (cwe_ids or []) if (item := normalize_cwe_id(raw))})
        # CapecIndex historically returns lexicographic IDs; keep that pool contract.
        return sorted(self._candidate_ids(normalized, policy))

    def _effective_status_policy(self, status_policy: str | None) -> str:
        policy = status_policy or self.status_policy
        if policy not in {"include_all", "exclude_deprecated_obsolete"}:
            raise ValueError(f"Unsupported CAPEC status policy: {policy}")
        return policy

    def _candidate_ids(
        self,
        normalized_cwes: list[str],
        policy: str,
        include_unrelated: bool = False,
    ) -> list[str]:
        candidate_ids = sorted(
            {capec_id for cwe in normalized_cwes for capec_id in self.by_cwe.get(cwe, ())},
            key=_capec_sort_key,
        )
        if include_unrelated and not normalized_cwes:
            candidate_ids = sorted(self.records, key=_capec_sort_key)
        if policy == "exclude_deprecated_obsolete":
            candidate_ids = [
                cid
                for cid in candidate_ids
                if self.status_for(cid).lower() not in {"deprecated", "obsolete"}
            ]
        return candidate_ids

    def _scores(
        self, method: str, description: str, cwes: list[str], ids: list[str]
    ) -> dict[str, float]:
        if method == "direct_relationship":
            return {cid: 0.0 for cid in ids}
        if not ids:
            return {}
        try:
            if method == "flask_tfidf_legacy":
                return self.flask_selector.scores(description, ids) if self.flask_selector else {}
            if method == "fastapi_tfidf_legacy":
                return dict(
                    rank_candidates(description, cwes, method="tfidf", index=self.fastapi_index)
                )
            return self._unified.scores(description, ids)
        except ValueError as exc:
            if "empty vocabulary" not in str(exc):
                raise
            # Empty/all-stopword vocabularies yield no lexical evidence. Retain
            # candidates deterministically with neutral scores.
            return {cid: 0.0 for cid in ids}

    def _result(
        self, capec_id: str, rank: int, score: float, method: str, cwes: list[str]
    ) -> dict[str, Any]:
        record = self.records[capec_id]
        related = sorted(self.edges_by_capec[capec_id] & set(cwes))
        safe_score = float(score) if math.isfinite(float(score)) else 0.0
        direct = bool(related)
        explanation = (
            f"Direct Related_Weakness relationship for {', '.join(related)}."
            if method == "direct_relationship"
            else f"Ranked by {method}; direct relationship evidence: {', '.join(related) or 'none'}; score is not calibrated."
        )
        return {
            "capec_id": capec_id,
            "name": record.name,
            "description": record.description,
            "status": self.status_for(capec_id),
            "rank": rank,
            "score": safe_score,
            "ranking_method": method,
            "is_direct_relationship": direct,
            "relationship_source": "MITRE CAPEC XML Related_Weakness",
            "relationship_type": "Related_Weakness",
            "relationship_evidence": [
                {
                    "cwe_id": edge.cwe_id,
                    "source_record": edge.source_record,
                    "relationship_source": edge.relationship_source,
                }
                for edge in self.catalog.relationships
                if edge.capec_id == capec_id and edge.cwe_id in related
            ],
            "related_cwe_ids": related,
            "explanation": explanation,
        }


class _UnifiedTfidf:
    """Fixed-corpus TF-IDF evaluation policy; separate from the legacy rankers."""

    def __init__(self, records: Mapping[str, CapecRecord]) -> None:
        self.ids = sorted(records, key=_capec_sort_key)
        self.vectorizer = None
        self.matrix = None
        try:
            from sklearn.feature_extraction.text import TfidfVectorizer

            docs = [
                _normalize_unified(f"{cid} {records[cid].name} {records[cid].description}")
                for cid in self.ids
            ]
            vectorizer = TfidfVectorizer(
                ngram_range=(1, 2),
                sublinear_tf=True,
                stop_words=sorted(STOPWORDS),
                token_pattern=r"(?u)\b\w+\b",
            )
            self.matrix = vectorizer.fit_transform(docs)
            self.vectorizer = vectorizer
        except ValueError:
            pass

    def scores(self, query: str, candidate_ids: list[str]) -> dict[str, float]:
        if (
            not self.vectorizer
            or self.matrix is None
            or not candidate_ids
            or not tokenize(_normalize_unified(query))
        ):
            return {cid: 0.0 for cid in candidate_ids}
        from sklearn.metrics.pairwise import cosine_similarity

        by_id = {cid: index for index, cid in enumerate(self.ids)}
        query_vec = self.vectorizer.transform([_normalize_unified(query)])
        vals = cosine_similarity(query_vec, self.matrix[[by_id[cid] for cid in candidate_ids]])[0]
        return {cid: float(value) for cid, value in zip(candidate_ids, vals, strict=True)}


def _capec_sort_key(capec_id: str) -> tuple[int, str]:
    return int(capec_id.split("-")[-1]), capec_id


def _safe_source_label(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(repo_path().resolve()))
    except ValueError:
        return "configured local XML snapshot"


def _method_tie_key(method: str, capec_id: str) -> tuple[int, str] | str:
    # FastAPI's existing `_rank` broke equal scores lexically; the Flask
    # selector used numeric CAPEC ordering. Preserve that difference explicitly.
    return capec_id if method == "fastapi_tfidf_legacy" else _capec_sort_key(capec_id)


def _normalize_unified(text: str) -> str:
    return " ".join(split_camel_case(unicodedata.normalize("NFKC", text or "")).split())
