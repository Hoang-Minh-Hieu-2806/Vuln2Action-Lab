"""Generate static, non-executed PoC drafts and reference code for test-set CVEs.

Uses the existing template generators plus CVE-specific read-only probe profiles.
Nothing is executed or fetched; every output is labelled NOT_EXECUTED / STATIC_ONLY
and keeps loopback defaults. Probes only check reflection or SQL-error signatures;
no data extraction, shell, persistence, or crash payload is generated.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from urllib.parse import quote

from vuln2action.domain import CveRecord
from vuln2action.generation.exploit_code import build_exploit_code
from vuln2action.generation.poc import build_poc_draft
from vuln2action.generation.t5 import flow_to_workflow

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "artifacts" / "test-poc-demo"
TEST_CVES = ("CVE-2000-1205", "CVE-1999-0022", "CVE-2002-2305")
CHECKPOINT = "ttalgies/v2a-t8-train-output/final"
BASE_URL = "http://127.0.0.1:8080"

# CVE-specific read-only probes, derived from each CVE description. These are
# class-level verification probes, not weaponized exploits.
PROFILES: dict[str, dict] = {
    "CVE-2000-1205": {
        "kind": "xss_reflection_probe",
        "path": "/cgi-bin/printenv.pl",
        "parameter": "q",
        "marker": "V2A_XSS_PROBE",
        "probe_value": '"><b>V2A_XSS_PROBE</b>',
        "expected": (
            "Raw <b>V2A_XSS_PROBE</b> in the response means the CGI echoes the query "
            "string without HTML encoding; 404/403 means the path is not present."
        ),
        "body": '''
PATH = "/cgi-bin/printenv.pl"
PARAMETER = "q"
MARKER = "V2A_XSS_PROBE"
PROBE_VALUE = f'"><b>{MARKER}</b>'


def main():
    args = parse_args()
    target = require_loopback(args.target, args.allow_non_loopback)
    path = f"{PATH}?{urlencode({PARAMETER: PROBE_VALUE})}"
    status, headers, body = request_path(target, path)
    text = body.decode("utf-8", "replace")
    print(f"[{status}] Content-Type={headers.get('Content-Type', '')!r} length={len(text)}")
    if f"<b>{MARKER}</b>" in text:
        print("RESULT: UNENCODED_REFLECTION_OBSERVED (benign HTML marker returned raw)")
        return 0
    print("RESULT: NO_UNENCODED_REFLECTION_EVIDENCE")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
''',
    },
    "CVE-2002-2305": {
        "kind": "sqli_error_probe",
        "path": "/agentadmin.php",
        "parameters": ("agentname", "agentpassword"),
        "probe_value": "1'",
        "expected": (
            "A new SQL error signature after the quote probe indicates the parameter "
            "reaches a query; it does not prove data extraction. Endpoint and method "
            "(GET) are assumptions from the CVE description, not verified."
        ),
        "body": '''
PATH = "/agentadmin.php"
PARAMETERS = ("agentname", "agentpassword")
BASELINE_VALUE = "1"
PROBE_VALUE = "1'"
SQL_ERROR_MARKERS = (
    "sql syntax",
    "mysql",
    "ora-",
    "postgresql",
    "sqlite",
    "odbc",
    "syntax error",
)


def build_path(parameter, value):
    return f"{PATH}?{urlencode({parameter: value})}"


def main():
    args = parse_args()
    target = require_loopback(args.target, args.allow_non_loopback)
    evidence = False
    for parameter in PARAMETERS:
        status, _, body = request_path(target, build_path(parameter, BASELINE_VALUE))
        baseline = body.decode("utf-8", "replace").lower()
        status, _, body = request_path(target, build_path(parameter, PROBE_VALUE))
        probe = body.decode("utf-8", "replace").lower()
        new_markers = [
            marker for marker in SQL_ERROR_MARKERS if marker in probe and marker not in baseline
        ]
        print(f"[{parameter} {status}] new SQL error markers={new_markers}")
        evidence = evidence or bool(new_markers)
    if evidence:
        print("RESULT: SQL_ERROR_SIGNATURE_OBSERVED (probe reached a query)")
        return 0
    print("RESULT: NO_SQL_ERROR_SIGNATURE")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
''',
    },
}

PROBE_HEADER = '''#!/usr/bin/env python3
"""CVE-specific read-only reference probe for __CVE_ID__ (__KIND__).

STATIC_ARTIFACT_NOT_EXECUTED: generated as text by Vuln2Action-Lab.
Provenance: built-in CVE profile on top of the template generator; not fetched from ExploitDB.
Reference only; loopback default; no extraction, shell, persistence, or destructive action.
"""

import argparse
import http.client
from urllib.parse import urlencode, urlsplit

DEFAULT_TARGET = "__DEFAULT_TARGET__"
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def parse_args():
    parser = argparse.ArgumentParser(
        description="Authorized, non-destructive verification reference probe."
    )
    parser.add_argument("--target", default=DEFAULT_TARGET)
    parser.add_argument(
        "--allow-non-loopback",
        action="store_true",
        help="Explicitly allow a non-loopback target (authorized testing only).",
    )
    return parser.parse_args()


def require_loopback(target, allow_non_loopback):
    host = (urlsplit(target).hostname or "").lower()
    if host not in LOOPBACK_HOSTS and not allow_non_loopback:
        raise SystemExit(
            "Refusing non-loopback target; pass --allow-non-loopback only with authorization."
        )
    if host not in LOOPBACK_HOSTS:
        print("WARNING: non-loopback target; confirm authorization and non-production scope.")
    return target


def request_path(target, path, headers=None):
    parts = urlsplit(target)
    if parts.scheme not in ("http", "https"):
        raise SystemExit("Only http/https targets are supported.")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if parts.scheme == "https":
        connection = http.client.HTTPSConnection(parts.hostname, port, timeout=5)
    else:
        connection = http.client.HTTPConnection(parts.hostname, port, timeout=5)
    base = parts.path.rstrip("/")
    full_path = (base + path) if base else path
    try:
        connection.request("GET", full_path, headers=headers or {})
        response = connection.getresponse()
        body = response.read(65536)
        return response.status, dict(response.getheaders()), body
    finally:
        connection.close()
'''


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _read_jsonl(path: Path, wanted: set[str] | None = None) -> dict[str, dict]:
    rows: dict[str, dict] = {}
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            row = json.loads(line)
            cve_id = row.get("cve_id")
            if wanted is None or cve_id in wanted:
                rows[cve_id] = row
    return rows


def _profile_script(cve_id: str, profile: dict) -> str:
    header = (
        PROBE_HEADER.replace("__CVE_ID__", cve_id)
        .replace("__KIND__", profile["kind"])
        .replace("__DEFAULT_TARGET__", BASE_URL)
    )
    return header.rstrip() + "\n" + profile["body"].lstrip("\n")


def _profile_poc(cve_id: str, profile: dict) -> dict:
    if profile["kind"] == "xss_reflection_probe":
        query = f"{profile['parameter']}={quote(profile['probe_value'], safe='')}"
        probes = [
            {
                "command": f'curl -sS -i "{BASE_URL}{profile["path"]}?{query}"',
                "expected_observation": profile["expected"],
                "risk": "READ_ONLY",
                "executed": False,
            }
        ]
    else:
        probes = []
        for parameter in profile["parameters"]:
            query = f"{parameter}={quote(profile['probe_value'], safe='')}"
            probes.append(
                {
                    "command": f'curl -sS -i "{BASE_URL}{profile["path"]}?{query}"',
                    "expected_observation": profile["expected"],
                    "risk": "READ_ONLY",
                    "executed": False,
                }
            )
    return {
        "cve_id": cve_id,
        "profile": profile["kind"],
        "source": "GENERATED_TEMPLATE",
        "execution_status": "NOT_EXECUTED",
        "validation_status": "STATIC_ONLY",
        "default_target": BASE_URL,
        "probes": probes,
        "not_claimed": [
            "Reference verification probe, not a verified exploit.",
            "Read-only; does not extract data, execute code, or modify state.",
            "Not executed; endpoint and method are assumptions from the CVE description.",
        ],
    }


def main() -> int:
    wanted = set(TEST_CVES)
    assignments = _read_jsonl(
        ROOT / "data/external/t8_group_split/split_assignments.jsonl", wanted
    )
    flows = _read_jsonl(ROOT / "data/external/t8_dataset/all_flows_slim.jsonl", wanted)
    preds = _read_jsonl(
        ROOT / "data/external/t8_full_eval_output/t5_group_split_test_eval/predictions.jsonl",
        wanted,
    )
    capec_catalog = {
        item["capec_id"]: item
        for item in json.loads(
            (ROOT / "data/processed/reproduction/capec.json").read_text(encoding="utf-8")
        )
    }

    for cve_id in TEST_CVES:
        assert assignments[cve_id]["split"] == "test", cve_id
        pred = preds[cve_id]
        flow = flows[cve_id]
        capec_id = flow["capec_id"]
        capec_name = capec_catalog.get(capec_id, {}).get("name", "")

        record = CveRecord(cve_id=cve_id, description=pred["input"])
        workflow = flow_to_workflow(
            pred["prediction"], record, [], provider="t5", checkpoint_id=CHECKPOINT
        )
        code = build_exploit_code(workflow, pred["input"], capec_name=capec_name)
        draft = build_poc_draft(workflow, cve_description=pred["input"])

        # Static syntax check only; the script is never imported or run.
        compile(code["script"], code["filename"], "exec")
        assert code["execution_status"] == "NOT_EXECUTED"
        assert draft["execution_status"] == "NOT_EXECUTED"

        files = {
            "flow_model_generated.txt": pred["prediction"],
            "workflow.json": json.dumps(
                workflow.model_dump(), indent=2, ensure_ascii=False
            ),
            "exploit_reference.txt": code["script"],
            "poc_draft.json": json.dumps(draft, indent=2, ensure_ascii=False),
        }
        profile = PROFILES.get(cve_id)
        if profile:
            script = _profile_script(cve_id, profile)
            compile(script, f"probe_{cve_id}.py", "exec")
            files["exploit_reference_cve.txt"] = script
            files["poc_draft_cve.json"] = json.dumps(
                _profile_poc(cve_id, profile), indent=2, ensure_ascii=False
            )

        out_dir = OUT / cve_id
        out_dir.mkdir(parents=True, exist_ok=True)
        for name, text in files.items():
            # Write exact UTF-8 bytes so hashes match on Windows and Linux.
            (out_dir / name).write_bytes(text.encode("utf-8"))

        manifest = {
            "cve_id": cve_id,
            "split": "test",
            "split_source": "data/external/t8_group_split/split_assignments.jsonl",
            "capec_id": capec_id,
            "capec_name": capec_name,
            "model_checkpoint": CHECKPOINT,
            "flow_source": "MODEL_GENERATED",
            "exploit_code_source": code["source"],
            "exploit_code_filename": code["filename"],
            "vulnerability_class": code["vulnerability_class"],
            "class_basis": code["class_basis"],
            "cve_profile": profile["kind"] if profile else None,
            "cve_profile_note": (
                None
                if profile
                else "no safe non-destructive class-specific probe; generic baseline only"
            ),
            "execution_status": "NOT_EXECUTED",
            "validation_status": code["validation_status"],
            "not_claimed": code["not_claimed"],
            "files_sha256": {name: _sha256(text) for name, text in files.items()},
        }
        (out_dir / "manifest.json").write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        print(
            cve_id,
            capec_id,
            code["vulnerability_class"],
            "profile=" + str(manifest["cve_profile"]),
            "steps=" + str(len(workflow.steps)),
            "execution=" + code["execution_status"],
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
