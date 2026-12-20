"""Resolve CVE identifiers from local records, then an optional NVD API."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from requests import RequestException

from vuln2action.connectors.nvd import NvdClient, parse_nvd_cve
from vuln2action.domain import CveRecord
from vuln2action.utils.filesystem import repo_path

_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


@dataclass(frozen=True)
class CveResolution:
    status: str
    cve: CveRecord | None = None
    provider: str = ""
    source_uri: str = ""
    source_record_id: str = ""
    source_snapshot: str = ""
    cwe_source: str = ""
    resolved_at: str = ""
    message: str = ""

    def model_dump(self) -> dict[str, Any]:
        source_uri = self.source_uri
        if source_uri and Path(source_uri).is_absolute():
            try:
                source_uri = (
                    Path(source_uri).resolve().relative_to(repo_path().resolve()).as_posix()
                )
            except ValueError:
                source_uri = "configured local CVE snapshot"
        return {
            "status": self.status,
            "cve": self.cve.model_dump(mode="json") if self.cve else None,
            "provider": self.provider,
            "source_uri": source_uri,
            "source_record_id": self.source_record_id,
            "source_snapshot": self.source_snapshot,
            "cwe_source": self.cwe_source,
            "resolved_at": self.resolved_at,
            "message": self.message,
        }


class CveResolver:
    """Resolve exact CVE IDs without synthesizing records or changing data."""

    def __init__(
        self,
        *,
        reproduction_records: dict[str, CveRecord],
        benchmark_path: str | Path,
        reproduction_source_uri: str = "data/processed/reproduction/cves.jsonl",
        sample_records: dict[str, CveRecord] | None = None,
        sample_source_uri: str = "data/samples/sample_cves.json",
        nvd_client: NvdClient | None = None,
        enable_nvd: bool = False,
        extra_benchmark_paths: tuple[str | Path, ...] = (),
    ) -> None:
        self.reproduction_records = reproduction_records
        self.reproduction_source_uri = reproduction_source_uri
        self.sample_records = sample_records or {}
        self.sample_source_uri = sample_source_uri
        self.benchmark_path = Path(benchmark_path)
        self.extra_benchmark_paths = tuple(Path(path) for path in extra_benchmark_paths)
        self.nvd_client = nvd_client
        self.enable_nvd = enable_nvd
        self._benchmark_records: dict[str, tuple[CveRecord, dict[str, Any], str]] | None = None
        self._benchmark_sources: dict[str, str] = {}

    @staticmethod
    def _now() -> str:
        return datetime.now(UTC).isoformat()

    def _benchmark(self) -> dict[str, tuple[CveRecord, dict[str, Any], str]]:
        if self._benchmark_records is not None:
            return self._benchmark_records
        records: dict[str, tuple[CveRecord, dict[str, Any], str]] = {}
        # The primary benchmark wins on duplicate CVE ids; extra files only add.
        for path in (self.benchmark_path, *self.extra_benchmark_paths):
            payload = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict) or not isinstance(payload.get("cases"), list):
                raise TypeError(f"Invalid CVE retrieval benchmark: {path}")
            label_source = str(payload.get("labels_source", ""))
            description = str(payload.get("description", ""))
            for case in payload["cases"]:
                if not isinstance(case, dict):
                    continue
                cve_id = str(case.get("cve_id", "")).strip().upper()
                summary = str(case.get("query", "")).strip()
                if not _CVE_ID.fullmatch(cve_id) or not summary or cve_id in records:
                    continue
                relevant = case.get("relevant")
                cwe_ids = [
                    value.strip().upper()
                    for value in (relevant if isinstance(relevant, list) else [])
                    if isinstance(value, str)
                    and re.fullmatch(r"CWE-\d+", value.strip(), re.IGNORECASE)
                ]
                record = CveRecord(cve_id=cve_id, description=summary, cwe=cwe_ids)
                records[cve_id] = (record, case, label_source or description)
                self._benchmark_sources[cve_id] = path.as_posix()
        self._benchmark_records = records
        return records

    def resolve(self, cve_id: str) -> CveResolution:
        requested = (cve_id or "").strip().upper()
        if not _CVE_ID.fullmatch(requested):
            return CveResolution(
                status="INVALID_CVE_ID",
                resolved_at=self._now(),
                message="Enter a CVE ID in the form CVE-YYYY-NNNN (at least four sequence digits).",
            )

        local = self.reproduction_records.get(requested)
        if local is not None:
            return CveResolution(
                status="RESOLVED_LOCAL",
                cve=local,
                provider="local_reproduction_dataset",
                source_uri=self.reproduction_source_uri,
                source_record_id=requested,
                cwe_source="CVE record",
                resolved_at=self._now(),
            )

        sample = self.sample_records.get(requested)
        if sample is not None:
            return CveResolution(
                status="RESOLVED_LOCAL",
                cve=sample,
                provider="local_sample_fixture",
                source_uri=self.sample_source_uri,
                source_record_id=requested,
                cwe_source="SAMPLE (fake)",
                resolved_at=self._now(),
                message="Fake sample CVE for offline demo only.",
            )

        local_error = ""
        try:
            benchmark = self._benchmark().get(requested)
        except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
            local_error = f"The local retrieval benchmark could not be read: {exc}"
            benchmark = None
        if benchmark is not None:
            record, case, label_source = benchmark
            match = re.search(r"downloaded\s+(\d{4}-\d{2}-\d{2})", label_source, re.IGNORECASE)
            return CveResolution(
                status="RESOLVED_LOCAL",
                cve=record,
                provider="local_retrieval_benchmark",
                source_uri=self._benchmark_sources.get(requested, self.benchmark_path.as_posix()),
                source_record_id=str(case.get("case_id", requested)),
                source_snapshot=match.group(1) if match else "",
                cwe_source=label_source,
                resolved_at=self._now(),
            )

        if self.enable_nvd:
            if self.nvd_client is None:
                return CveResolution(
                    status="SOURCE_UNAVAILABLE",
                    provider="NVD API 2.0",
                    source_uri="https://services.nvd.nist.gov/rest/json/cves/2.0",
                    resolved_at=self._now(),
                    message="NVD lookup is enabled but no NVD client is configured.",
                )
            try:
                raw = self.nvd_client.fetch_cve(requested)
                record = parse_nvd_cve(raw)
                if record.cve_id.upper() != requested:
                    raise ValueError(
                        f"NVD returned {record.cve_id!r} for requested ID {requested!r}"
                    )
            except KeyError:
                return CveResolution(
                    status="CVE_NOT_FOUND",
                    provider="NVD API 2.0",
                    source_uri="https://services.nvd.nist.gov/rest/json/cves/2.0",
                    source_record_id=requested,
                    resolved_at=self._now(),
                    message=f"NVD returned no record for {requested}.",
                )
            except (OSError, RequestException, RuntimeError, TypeError, ValueError) as exc:
                return CveResolution(
                    status="SOURCE_UNAVAILABLE",
                    provider="NVD API 2.0",
                    source_uri="https://services.nvd.nist.gov/rest/json/cves/2.0",
                    source_record_id=requested,
                    resolved_at=self._now(),
                    message=f"NVD lookup failed: {type(exc).__name__}: {exc}",
                )
            return CveResolution(
                status="RESOLVED_EXTERNAL",
                cve=record,
                provider="NVD API 2.0",
                source_uri="https://services.nvd.nist.gov/rest/json/cves/2.0",
                source_record_id=record.cve_id,
                cwe_source="NVD CVE record",
                resolved_at=self._now(),
            )

        return CveResolution(
            status="SOURCE_UNAVAILABLE" if local_error else "NOT_IN_LOCAL_DATASET",
            provider="local_retrieval_benchmark" if local_error else "",
            source_uri=self.benchmark_path.as_posix() if local_error else "",
            resolved_at=self._now(),
            message=local_error
            or (
                f"{requested} is not in the local reproduction dataset or local retrieval benchmark. "
                "Optional NVD lookup is disabled."
            ),
        )
