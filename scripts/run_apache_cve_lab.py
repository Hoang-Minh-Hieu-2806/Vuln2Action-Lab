"""Offline entrypoint for the fixed CVE-2021-41773 lab workflow."""

from __future__ import annotations

import argparse
import os
import re
import sys
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from vuln2action.config import load_settings
from vuln2action.connectors.cve_resolution import CveResolver
from vuln2action.connectors.labs import load_lab_manifest
from vuln2action.evidence import save_report
from vuln2action.pipeline import run_pipeline
from vuln2action.reproduction.authorization import (
    RealExecutionAuthorization,
    issue_real_execution_authorization,
    require_real_execution_authorization,
)

ROOT = Path(__file__).resolve().parents[1]
CVE_ID = "CVE-2021-41773"
LAB_ID = "cve-2021-41773-apache"
RUN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{7,31}$")
RUNTIME_AUTH = "V2A_APACHE_LAB_RUNTIME_AUTHORIZED"
IMAGE_ENV = (
    "V2A_APACHE_249_BASE_IMAGE",
    "V2A_APACHE_251_BASE_IMAGE",
    "V2A_VERIFIER_BASE_IMAGE",
)
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _complete_dual_target_pass(validation: object, run_id: str) -> bool:
    if not isinstance(validation, dict):
        return False
    targets = validation.get("targets")
    observations = validation.get("observations")
    artifacts = validation.get("evidence_artifacts")
    logs = validation.get("bounded_logs")
    if (
        validation.get("status") != "PASS"
        or validation.get("lab_id") != LAB_ID
        or validation.get("cve_id") != CVE_ID
        or validation.get("workflow_source") != "REFERENCE_WORKFLOW"
        or validation.get("run_id") != run_id
        or validation.get("teardown_status") != "SUCCEEDED"
        or not validation.get("timestamp")
        or not validation.get("verification_method")
        or validation.get("verifier_exit_status") != 0
        or not isinstance(targets, dict)
        or set(targets) != {"vulnerable", "patched"}
        or not isinstance(observations, dict)
        or set(observations) != {"vulnerable", "patched"}
        or not isinstance(artifacts, list)
        or not artifacts
        or not isinstance(logs, dict)
        or not {"verifier", "vulnerable", "patched"}.issubset(logs)
        or not isinstance(validation.get("verifier_image"), dict)
    ):
        return False
    verifier_image = validation["verifier_image"]
    if not re.fullmatch(
        r"[^\s@]+@sha256:[0-9a-f]{64}", str(verifier_image.get("image_reference", ""))
    ) or not re.fullmatch(r"sha256:[0-9a-f]{64}", str(verifier_image.get("image_id", ""))):
        return False
    expected = {"vulnerable": "2.4.49", "patched": "2.4.51"}
    for role, version in expected.items():
        target = targets[role]
        if (
            target.get("version") != version
            or not re.fullmatch(
                r"[^\s@]+@sha256:[0-9a-f]{64}", str(target.get("image_reference", ""))
            )
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", str(target.get("image_id", "")))
            or not SHA256_RE.fullmatch(str(target.get("configuration_sha256", "")))
            or not SHA256_RE.fullmatch(str(target.get("canary_sha256", "")))
            or target.get("canary_identity") != str(target.get("canary_sha256", ""))[:16]
            or target.get("container_status") != "running"
            or target.get("container_exit_status") != 0
        ):
            return False
    if targets["vulnerable"]["configuration_sha256"] != targets["patched"]["configuration_sha256"]:
        return False
    artifact_paths: set[str] = set()
    for artifact in artifacts:
        if (
            not isinstance(artifact, dict)
            or not artifact.get("path")
            or not SHA256_RE.fullmatch(str(artifact.get("sha256", "")))
        ):
            return False
        artifact_paths.add(str(artifact["path"]))
    if artifact_paths != {
        "lab.yaml",
        "docker-compose.yml",
        "target/httpd.conf",
        "target/Dockerfile",
        "validation/Dockerfile",
        "validation/verifier.py",
    }:
        return False
    vulnerable = observations["vulnerable"]
    patched = observations["patched"]
    return (
        vulnerable.get("health_status") in range(200, 500)
        and vulnerable.get("probe_status") == 200
        and vulnerable.get("canary_observed") is True
        and vulnerable.get("canary_sha256") == targets["vulnerable"]["canary_sha256"]
        and patched.get("health_status") in range(200, 500)
        and patched.get("probe_status") in {403, 404}
        and patched.get("canary_observed") is False
    )


@contextmanager
def _run_environment(run_id: str, attempt_token: str) -> Iterator[None]:
    old_run = os.environ.get("V2A_LAB_RUN_ID")
    old_attempt = os.environ.get("V2A_LAB_ATTEMPT_TOKEN")
    os.environ["V2A_LAB_RUN_ID"] = run_id
    os.environ["V2A_LAB_ATTEMPT_TOKEN"] = attempt_token
    try:
        yield
    finally:
        if old_run is None:
            os.environ.pop("V2A_LAB_RUN_ID", None)
        else:
            os.environ["V2A_LAB_RUN_ID"] = old_run
        if old_attempt is None:
            os.environ.pop("V2A_LAB_ATTEMPT_TOKEN", None)
        else:
            os.environ["V2A_LAB_ATTEMPT_TOKEN"] = old_attempt


def build_resolver() -> CveResolver:
    return CveResolver(
        reproduction_records={},
        benchmark_path=ROOT / "evaluation" / "datasets" / "retrieval_benchmark.json",
        enable_nvd=False,
    )


def run(
    cve_id: str,
    run_id: str,
    authorization: RealExecutionAuthorization | None = None,
) -> tuple[dict[str, object], Path]:
    if cve_id.upper() != CVE_ID:
        raise ValueError(f"This runner accepts only {CVE_ID}")
    if not RUN_ID_RE.fullmatch(run_id):
        raise ValueError("run ID must be 8-32 lowercase letters, digits, or hyphens")
    execute = authorization is not None
    if execute:
        require_real_execution_authorization(authorization, lab_id=LAB_ID)
        missing = [
            name
            for name in IMAGE_ENV
            if not re.fullmatch(r"[^\s@]+@sha256:[0-9a-f]{64}", os.environ.get(name, ""))
        ]
        # The controller performs strict digest validation before any Docker command.
        if missing:
            raise ValueError(f"pinned image references are required before execution: {missing}")

    resolution = build_resolver().resolve(CVE_ID)
    if (
        resolution.status != "RESOLVED_LOCAL"
        or resolution.provider != "local_retrieval_benchmark"
        or resolution.cve is None
    ):
        raise RuntimeError("CVE could not be resolved from the local retrieval benchmark")
    manifest = load_lab_manifest(LAB_ID)
    if manifest.vulnerability_id != CVE_ID:
        raise ValueError("Apache lab manifest does not match the resolved CVE")
    cve = resolution.cve.model_copy(update={"lab_id": LAB_ID})

    settings = load_settings()
    settings = settings.model_copy(
        update={
            "pipeline": settings.pipeline.model_copy(
                update={"lab_id": LAB_ID, "simulate_execution": not execute}
            ),
            "labs": settings.labs.model_copy(update={"timeout_seconds": 600}),
        }
    )
    attempt_token = uuid.uuid4().hex
    with _run_environment(run_id, attempt_token):
        outcome = run_pipeline(
            cve,
            settings=settings,
            provider="reference_workflow",
            backend="keyword",
            simulate=not execute,
            execution_authorization=authorization,
        )
    teardown_ran = any(line.startswith("[teardown] exit=") for line in outcome.execution.log)
    teardown_ok = any(line == "[teardown] exit=0" for line in outcome.execution.log)
    cleanup_status = (
        "NOT_RUN_SIMULATION"
        if outcome.execution.simulated
        else "SUCCEEDED"
        if teardown_ran and teardown_ok and not outcome.execution.error
        else "FAILED_OR_UNCONFIRMED"
    )
    if isinstance(outcome.execution.validation, dict):
        outcome.execution.validation["teardown_status"] = cleanup_status
    runtime_pass = (
        execute
        and not outcome.execution.simulated
        and outcome.result.status.value == "PASS"
        and cleanup_status == "SUCCEEDED"
        and _complete_dual_target_pass(outcome.execution.validation, run_id)
    )
    payload = outcome.to_dict()
    payload["run_metadata"] = {
        "run_id": run_id,
        "attempt_id": attempt_token,
        "workflow_source": "REFERENCE_WORKFLOW",
        "resolution_source": resolution.provider,
        "resolution_record_id": resolution.source_record_id,
        "execution_mode": "REAL_LAB_EXECUTION" if execute else "SIMULATED_EXECUTION",
        "cleanup_status": cleanup_status,
        "report_classification": (
            "REAL_CVE_E2E_PASS"
            if runtime_pass
            else "REAL_CVE_E2E_NOT_PASS"
            if execute
            else "IMPLEMENTATION_NOT_RUNTIME_VERIFIED"
        ),
    }
    paths = save_report(
        f"apache-cve-41773-{run_id}",
        payload,
        output_dir=settings.evidence.output_dir,
    )
    return payload, Path(paths.run_dir)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the local Apache CVE-2021-41773 lab.")
    parser.add_argument("--cve", default=CVE_ID)
    parser.add_argument("--run-id", default=uuid.uuid4().hex[:16])
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Request real lab execution; also requires the separate runtime authorization environment gate.",
    )
    args = parser.parse_args(argv)
    try:
        authorization = (
            issue_real_execution_authorization(
                cli_opt_in=args.execute,
                lab_id=LAB_ID,
                profile="apache",
            )
            if args.execute
            else None
        )
        payload, report_dir = run(args.cve, args.run_id, authorization=authorization)
    except (ValueError, RuntimeError, PermissionError, FileNotFoundError, FileExistsError) as exc:
        print(f"Apache lab runner refused: {exc}", file=sys.stderr)
        return 2
    print(f"CVE: {payload['cve_id']}")
    print(f"Workflow: REFERENCE_WORKFLOW (provider={payload['provider']})")
    print(f"Status: {payload['result']['status']}")
    print(f"Classification: {payload['run_metadata']['report_classification']}")
    print(f"Evidence: {report_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
