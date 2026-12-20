from pathlib import Path

import pytest

from vuln2action.connectors.cve_resolution import CveResolver
from vuln2action.domain import CveRecord


@pytest.fixture
def benchmark(tmp_path: Path) -> Path:
    path = tmp_path / "retrieval_benchmark.json"
    path.write_text(
        '{"description":"CVE description to CWE labels",'
        '"labels_source":"NVD 2.0 API, downloaded 2026-10-27",'
        '"cases":[{"case_id":"RET-007","cve_id":"CVE-2021-44228",'
        '"query":"Apache Log4j2 JNDI description.",'
        '"relevant":["CWE-502","CWE-917"]}]}',
        encoding="utf-8",
    )
    return path


class StubNvd:
    def __init__(self, result=None, error=None):
        self.result = result
        self.error = error
        self.calls = []

    def fetch_cve(self, cve_id):
        self.calls.append(cve_id)
        if self.error:
            raise self.error
        return self.result


def test_reproduction_record_has_priority_over_benchmark(benchmark: Path):
    sample = CveRecord(cve_id="CVE-2021-44228", description="local reproduction record")
    resolver = CveResolver(reproduction_records={sample.cve_id: sample}, benchmark_path=benchmark)

    result = resolver.resolve("cve-2021-44228")

    assert result.status == "RESOLVED_LOCAL"
    assert result.cve == sample
    assert result.provider == "local_reproduction_dataset"
    assert result.source_record_id == "CVE-2021-44228"


def test_benchmark_resolution_preserves_description_cwe_and_provenance(benchmark: Path):
    result = CveResolver(reproduction_records={}, benchmark_path=benchmark).resolve(
        "CVE-2021-44228"
    )

    assert result.status == "RESOLVED_LOCAL"
    assert result.cve.description == "Apache Log4j2 JNDI description."
    assert result.cve.cwe == ["CWE-502", "CWE-917"]
    assert result.provider == "local_retrieval_benchmark"
    assert result.source_record_id == "RET-007"
    assert result.source_snapshot == "2026-10-27"
    assert "NVD 2.0 API" in result.cwe_source


def test_invalid_and_not_local_ids_do_not_call_nvd(benchmark: Path):
    nvd = StubNvd(error=KeyError("CVE not found"))
    resolver = CveResolver(
        reproduction_records={}, benchmark_path=benchmark, nvd_client=nvd, enable_nvd=True
    )

    invalid = resolver.resolve("CVE-21-x")
    missing = resolver.resolve("CVE-2099-12345")

    assert invalid.status == "INVALID_CVE_ID"
    assert missing.status == "CVE_NOT_FOUND"
    assert nvd.calls == ["CVE-2099-12345"]


def test_disabled_nvd_returns_not_local_without_network(benchmark: Path):
    nvd = StubNvd()
    resolver = CveResolver(reproduction_records={}, benchmark_path=benchmark, nvd_client=nvd)

    result = resolver.resolve("CVE-2099-12345")

    assert result.status == "NOT_IN_LOCAL_DATASET"
    assert nvd.calls == []


def test_optional_nvd_success_and_source_failure_are_distinct(benchmark: Path):
    record = {
        "cve": {
            "id": "CVE-2099-12345",
            "vulnStatus": "Analyzed",
            "published": "2026-12-01T00:00:00.000",
            "descriptions": [{"lang": "en", "value": "NVD description."}],
            "weaknesses": [{"description": [{"lang": "en", "value": "CWE-78"}]}],
        }
    }
    resolver = CveResolver(
        reproduction_records={},
        benchmark_path=benchmark,
        nvd_client=StubNvd(result=record),
        enable_nvd=True,
    )
    failed = CveResolver(
        reproduction_records={},
        benchmark_path=benchmark,
        nvd_client=StubNvd(error=TimeoutError("timed out")),
        enable_nvd=True,
    )

    resolved = resolver.resolve("CVE-2099-12345")
    unavailable = failed.resolve("CVE-2099-12345")

    assert resolved.status == "RESOLVED_EXTERNAL"
    assert resolved.cve.description == "NVD description."
    assert resolved.cve.cwe == ["CWE-78"]
    assert resolved.provider == "NVD API 2.0"
    assert unavailable.status == "SOURCE_UNAVAILABLE"
    assert "timed out" in unavailable.message


def test_optional_nvd_not_found_is_not_source_failure(benchmark: Path):
    result = CveResolver(
        reproduction_records={},
        benchmark_path=benchmark,
        nvd_client=StubNvd(error=KeyError("empty NVD result")),
        enable_nvd=True,
    ).resolve("CVE-2099-12345")

    assert result.status == "CVE_NOT_FOUND"


def test_optional_nvd_rejects_mismatched_record_id(benchmark: Path):
    result = CveResolver(
        reproduction_records={},
        benchmark_path=benchmark,
        nvd_client=StubNvd(
            result={
                "cve": {
                    "id": "CVE-2099-54321",
                    "descriptions": [{"lang": "en", "value": "wrong record"}],
                }
            }
        ),
        enable_nvd=True,
    ).resolve("CVE-2099-12345")

    assert result.status == "SOURCE_UNAVAILABLE"
    assert "returned 'CVE-2099-54321'" in result.message


def test_extra_benchmark_paths_add_records_without_overriding_primary(
    benchmark: Path, tmp_path: Path
):
    extra = tmp_path / "demo_seed45_test.json"
    extra.write_text(
        '{"description":"demo test split","labels_source":"seed-45 test",'
        '"cases":[{"case_id":"RET-TEST-001","cve_id":"CVE-2023-40299",'
        '"query":"Kong Insomnia description.","relevant":[]},'
        '{"case_id":"RET-OVERRIDE","cve_id":"CVE-2021-44228",'
        '"query":"should not win","relevant":["CWE-1"]}]}',
        encoding="utf-8",
    )
    resolver = CveResolver(
        reproduction_records={},
        benchmark_path=benchmark,
        extra_benchmark_paths=(extra,),
    )

    added = resolver.resolve("CVE-2023-40299")
    assert added.provider == "local_retrieval_benchmark"
    assert added.cve.description == "Kong Insomnia description."
    assert added.source_uri == extra.as_posix()

    primary = resolver.resolve("CVE-2021-44228")
    assert primary.cve.description == "Apache Log4j2 JNDI description."
    assert primary.source_uri == benchmark.as_posix()
