"""Safe presentation data for the local, non-executing CVE demo workspace."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from vuln2action.domain import Workflow

SAFE_FILE = re.compile(r"[A-Za-z0-9_.-]+\Z")


def analysis_view(result: dict) -> dict:
    """Keep provenance and candidate metadata, excluding PoC text and code snippets."""
    capec = result["capec_mapping"]
    direct = result["exploitdb"]["direct_cve_mapping"]
    semantic = result["exploitdb"]["technique_semantic_mapping"]
    return {
        "cve_id": result["cve_id"],
        "description": result["description"],
        "record_kind": result["record_kind"],
        "resolution": result["resolution"],
        "cwe": result["weakness_mapping"],
        "capec": {
            "status": capec["status"],
            "kind": capec["kind"],
            "selected_capec_id": capec["selected_capec_id"],
            "selected_capec_name": result["selected_capec_name"],
            "score": capec["score"],
            "method": capec["method"],
            "source": capec["source"],
            "message": capec["message"],
            "candidates": [
                {
                    "capec_id": row["capec_id"],
                    "name": row.get("name", ""),
                    "score": row.get("score"),
                    "related_cwe_ids": row.get("related_cwe_ids", []),
                    "relationship_source": row.get("relationship_source", ""),
                    "is_direct_relationship": row.get("is_direct_relationship", False),
                }
                for row in result["capec_selection"].get("results", [])[:8]
            ],
        },
        "exploitdb": {
            "direct_status": direct["status"],
            "direct_source": direct.get("source", ""),
            "direct_source_hash": direct.get("source_hash", ""),
            "direct_matches": [
                {"edb_id": item["edb_id"], "title": item["title"]}
                for item in direct.get("matches", [])[:8]
            ],
            "semantic_status": semantic["status"],
            "semantic_candidates": [
                {
                    "edb_id": candidate["edb_id"],
                    "title": candidate.get("edb_title", ""),
                    "score": candidate.get("match_score"),
                }
                for technique in semantic.get("techniques", [])[:8]
                for candidate in technique.get("candidates", [])[:3]
            ],
        },
    }


def workflow_view(workflow: Workflow | None) -> list[dict]:
    if workflow is None:
        return []
    return [
        {
            "number": index,
            "id": step.id,
            "action": step.action,
            "target": (
                "Local Apache comparison lab (not started)"
                if workflow.lab_id
                else "Static reference only; no lab configured or started"
            ),
            "parameters": {},
            "expected_result": "Planned comparison only; no observation was collected.",
            "evidence_requirement": "A separately authorized run and recorded observations.",
            "safety_status": "STATIC_REFERENCE_ONLY",
        }
        for index, step in enumerate(workflow.steps, 1)
    ]


def verified_run_files(run_dir: Path) -> list[dict]:
    """Reload the run manifest and check every artifact before it is displayed/exported."""
    run_dir = run_dir.resolve()
    manifest_path = run_dir / "evidence_manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ValueError("EVIDENCE_MANIFEST_MISSING")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest.get("run_id") != run_dir.name or not isinstance(manifest.get("files"), dict):
            raise ValueError("EVIDENCE_MANIFEST_INVALID")
        records = []
        for name, declared in sorted(manifest["files"].items()):
            if not SAFE_FILE.fullmatch(name) or not isinstance(declared, dict):
                raise ValueError("EVIDENCE_MANIFEST_INVALID")
            path = run_dir / name
            if (
                path.is_symlink()
                or not path.is_file()
                or not path.resolve().is_relative_to(run_dir)
            ):
                raise ValueError("EVIDENCE_FILE_MISSING")
            content = path.read_bytes()
            digest = hashlib.sha256(content).hexdigest()
            if digest != declared.get("sha256") or len(content) != declared.get("size_bytes"):
                raise ValueError("EVIDENCE_HASH_MISMATCH")
            records.append(
                {"file": name, "sha256": digest, "size_bytes": len(content), "integrity": "MATCH"}
            )
        return records
    except (OSError, TypeError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("EVIDENCE_MANIFEST_INVALID") from exc


def markdown_report(report: dict) -> str:
    """Downloadable summary of persisted facts, with no executable procedure."""
    analysis = report["analysis"]
    capec = analysis["capec"]
    line = lambda value: " ".join(str(value).splitlines())
    rows = [
        f"# Vuln2Action demo: {line(report['cve_id'])}",
        "",
        f"Run ID: `{line(report['run_id'])}`",
        f"Execution: **{line(report['execution_status'])}**; lab: **NOT_RUN**",
        f"Workflow source: **{line(report['workflow_source'])}**",
        "",
        "## Local CVE input",
        "",
        line(analysis["description"]),
        f"Source: {line(analysis['resolution'].get('source_uri', ''))} ({line(analysis['resolution'].get('provider', ''))})",
        f"CWE labels: {', '.join(analysis['cwe']['cwe_ids']) or 'unavailable'}",
        "",
        "## CAPEC candidate",
        "",
        f"{line(capec['selected_capec_id'] or 'unavailable')} — {line(capec['status'])}; method: {line(capec['method'])}; score: {line(capec['score'])}",
        "This is a CWE-linked candidate, not a verified CVE-to-CAPEC link.",
        "",
        "## Static workflow",
        "",
    ]
    rows.extend(
        f"{step['number']}. {line(step['action'])} — {line(step['safety_status'])}"
        for step in report["workflow_steps"]
    )
    rows.extend(
        [
            "",
            "## Review and preflight",
            "",
            f"Action gate: {line(report['action_preview']['status']) if report['action_preview'] else 'UNAVAILABLE'}",
            f"Review readiness: {line(report['review']['readiness']) if report['review'] else 'UNAVAILABLE'}",
            f"Static preflight: {line(report['preflight']['status']) if report['preflight'] else 'UNAVAILABLE'}",
            "",
            "## Evidence",
            "",
        ]
    )
    rows.extend(
        f"- `{item['file']}` SHA-256 `{item['sha256']}` — {item['integrity']}"
        for item in report["evidence"]
    )
    if report.get("poc"):
        rows += ["", "## PoC draft (reference only, NOT executed)", ""]
        rows.append(f"Probes target `{line(report['poc']['lab_base_url'])}` only.")
        rows.extend(
            f"{step['number']}. {line(step['action'])}: `{line(step['command'])}`"
            for step in report["poc"]["steps"]
        )
    if report.get("exploit_code"):
        code = report["exploit_code"]
        rows += [
            "",
            "## Generated exploit code (reference only, NOT_EXECUTED)",
            "",
            f"Class: `{line(code['vulnerability_class'])}` · source: {line(code['source'])}",
            f"Safety: {line(code['safety'])}",
            "",
            "```python",
            code["script"].rstrip(),
            "```",
        ]
    rows.extend(["", "No image, container, exploit, or CVE reproduction was verified.", ""])
    return "\n".join(rows)
