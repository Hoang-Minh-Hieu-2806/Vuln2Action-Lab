"""Measure local rule-based CVE analysis without model loading or lab execution."""

from __future__ import annotations

import argparse
import csv
import ctypes
import hashlib
import json
import platform
import statistics
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT, ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from vuln2action.domain import CveRecord
from vuln2action.pipeline.analyze import analyze_cve

PILOT_SHA256 = "2f092cf4e53e550c0d69daf40da104f0a7e87174762b4780d59abc47a8d96cd2"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_normalized_text_file(path: Path) -> str:
    """Hash UTF-8 text with LF line endings for cross-platform stability."""
    content = path.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return hashlib.sha256(content).hexdigest()


def memory_status() -> dict[str, int]:
    if sys.platform == "win32":

        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        status = MEMORYSTATUSEX()
        status.dwLength = ctypes.sizeof(status)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            raise OSError("GlobalMemoryStatusEx failed")
        return {"total_bytes": status.ullTotalPhys, "available_bytes": status.ullAvailPhys}
    if Path("/proc/meminfo").is_file():
        info = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, _, value = line.partition(":")
            if key in {"MemTotal", "MemAvailable"}:
                info[key] = int(value.strip().split()[0]) * 1024
        return {"total_bytes": info["MemTotal"], "available_bytes": info["MemAvailable"]}
    try:
        import psutil
    except ImportError as exc:
        raise RuntimeError("System RAM measurement requires Windows, /proc, or psutil") from exc
    memory = psutil.virtual_memory()
    return {"total_bytes": memory.total, "available_bytes": memory.available}


def process_memory_bytes() -> int:
    if sys.platform == "win32":

        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_ulong),
                ("PageFaultCount", ctypes.c_ulong),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(counters)
        get_current_process = ctypes.windll.kernel32.GetCurrentProcess
        get_current_process.restype = ctypes.c_void_p
        get_memory_info = ctypes.windll.psapi.GetProcessMemoryInfo
        get_memory_info.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
            ctypes.c_ulong,
        ]
        get_memory_info.restype = ctypes.c_int
        if not get_memory_info(get_current_process(), ctypes.byref(counters), counters.cb):
            raise OSError("GetProcessMemoryInfo failed")
        return int(counters.WorkingSetSize)
    try:
        import psutil

        return int(psutil.Process().memory_info().rss)
    except ImportError:
        import resource

        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return int(rss if sys.platform == "darwin" else rss * 1024)


def load_pilot(path: Path) -> list[dict[str, str]]:
    if sha256_normalized_text_file(path) != PILOT_SHA256:
        raise ValueError("human-evaluation pilot dataset hash differs from its verified package")
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    if len(rows) != 20 or len({row.get("cve_id") for row in rows}) != 20:
        raise ValueError("expected exactly 20 distinct CVEs from the reviewer pilot")
    if any(not row.get("cve_description", "").strip() for row in rows):
        raise ValueError("pilot contains a CVE without a description")
    return rows


def run_measurement(pilot_path: Path, repeats: int = 3) -> dict[str, Any]:
    if repeats < 1:
        raise ValueError("repeats must be >= 1")
    rows = load_pilot(pilot_path)
    before_system = memory_status()
    process_before = process_memory_bytes()
    samples = []
    for repeat in range(1, repeats + 1):
        for row in rows:
            cve = CveRecord(
                cve_id=row["cve_id"],
                description=row["cve_description"],
                cwe=[row["cwe_context_from_capec"]]
                if row.get("cwe_context_from_capec", "").strip().startswith("CWE-")
                else [],
            )
            start = time.perf_counter()
            outcome = analyze_cve(
                cve,
                provider="rule_based",
                top_k=3,
                backend="keyword",
                capec_method="tfidf",
            )
            elapsed_ms = (time.perf_counter() - start) * 1000
            samples.append(
                {
                    "repeat": repeat,
                    "cve_id": cve.cve_id,
                    "latency_ms": elapsed_ms,
                    "process_working_set_bytes": process_memory_bytes(),
                    "context_count": len(outcome.contexts),
                    "workflow_steps": len(outcome.workflow.steps),
                    "provider": outcome.provider,
                    "retrieval_backend": "keyword",
                }
            )
    after_system = memory_status()
    latencies = [row["latency_ms"] for row in samples]
    working_sets = [row["process_working_set_bytes"] for row in samples]
    peak_working = max(working_sets, default=process_before)
    return {
        "status": "MEASURED_RULE_BASED_ANALYSIS_ONLY",
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "input": {
            "path": str(pilot_path),
            "sha256": sha256_normalized_text_file(pilot_path),
            "cases": len(rows),
            "selection_note": "20-case human-review sample stratified using T5 sentence-BLEU within CAPEC; selection bias applies.",
            "capec_catalog": {
                "path": str(ROOT / "data/raw/capec/capec_latest.xml"),
                "sha256": sha256_file(ROOT / "data/raw/capec/capec_latest.xml")
                if (ROOT / "data/raw/capec/capec_latest.xml").is_file()
                else None,
            },
        },
        "protocol": {
            "repeats": repeats,
            "calls": len(samples),
            "provider": "rule_based",
            "retrieval_backend": "keyword",
            "capec_mapping": "TF-IDF using local CAPEC snapshot; graceful fallback if snapshot is unavailable",
            "path": "analyze_cve retrieval + rule-based generation only",
            "lab_execution": False,
            "model_checkpoint_loaded": False,
            "warmup": "none; first pass includes cold-start effects",
        },
        "environment": {
            "os": platform.platform(),
            "architecture": platform.machine(),
            "processor": platform.processor(),
            "python": platform.python_version(),
            "system_ram_before": before_system,
            "system_ram_after": after_system,
            "system_ram_available_before_gib": before_system["available_bytes"] / 1024**3,
            "process_working_set_before_bytes": process_before,
        },
        "summary": {
            "latency_ms": {
                "min": min(latencies),
                "mean": statistics.mean(latencies),
                "max": max(latencies),
                "n": len(latencies),
            },
            "process_working_set_mib": {
                "min": min(working_sets) / 1024**2,
                "mean": statistics.mean(working_sets) / 1024**2,
                "max": peak_working / 1024**2,
                "max_delta_from_before": max(0, peak_working - process_before) / 1024**2,
                "n": len(working_sets),
            },
            "per_repeat_latency_ms": {
                str(repeat): statistics.mean(
                    row["latency_ms"] for row in samples if row["repeat"] == repeat
                )
                for repeat in range(1, repeats + 1)
            },
        },
        "samples": samples,
        "limitations": [
            "This measures lexical retrieval plus rule-based text generation, not Docker/lab execution or T5 inference.",
            "The 20 cases were selected using the existing T5 BLEU distribution and are not an unbiased workload sample.",
            "RAM values are process working-set snapshots after each request; they are not GPU memory or an isolated per-request allocation profile.",
            "NOT COMPARABLE with the paper's A100 measurements.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--pilot", type=Path, default=ROOT / "reports/human-evaluation/pilot-dataset.csv"
    )
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--out", type=Path, required=True, help="New JSON path; must not exist")
    args = parser.parse_args(argv)
    if args.out.exists():
        raise FileExistsError(args.out)
    result = run_measurement(args.pilot, args.repeats)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(result, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    print(
        json.dumps(
            {
                "summary": result["summary"],
                "environment": result["environment"],
                "protocol": result["protocol"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
