"""Authorization is required at every real execution boundary."""

from types import SimpleNamespace

import pytest

from api.routes import reproduction as reproduction_route
from vuln2action.config import load_settings
from vuln2action.connectors import get_sample_cve
from vuln2action.domain import ExecutionResult, ReproductionStatus, Workflow, WorkflowStep
from vuln2action.pipeline import run_pipeline
from vuln2action.reproduction.authorization import (
    RealExecutionAuthorization,
    issue_real_execution_authorization,
    require_real_execution_authorization,
)


def test_capability_requires_cli_opt_in_and_environment(monkeypatch):
    monkeypatch.setenv("V2A_REAL_EXECUTION_AUTHORIZED", "1")
    with pytest.raises(PermissionError, match="explicit --execute"):
        issue_real_execution_authorization(cli_opt_in=False, lab_id="cve-001")
    monkeypatch.delenv("V2A_REAL_EXECUTION_AUTHORIZED")
    with pytest.raises(PermissionError, match="V2A_REAL_EXECUTION_AUTHORIZED=1"):
        issue_real_execution_authorization(cli_opt_in=True, lab_id="cve-001")
    monkeypatch.setenv("V2A_APACHE_LAB_RUNTIME_AUTHORIZED", "1")
    with pytest.raises(PermissionError, match="V2A_REAL_EXECUTION_AUTHORIZED=1"):
        issue_real_execution_authorization(cli_opt_in=True, lab_id="cve-001")


def test_capability_is_opaque_scoped_and_not_serializable_as_authority(monkeypatch):
    monkeypatch.setenv("V2A_REAL_EXECUTION_AUTHORIZED", "1")
    capability = issue_real_execution_authorization(cli_opt_in=True, lab_id="cve-001")
    assert isinstance(capability, RealExecutionAuthorization)
    require_real_execution_authorization(capability, lab_id="cve-001")
    with pytest.raises(PermissionError, match="another lab"):
        require_real_execution_authorization(capability, lab_id="cve-002")
    with pytest.raises(PermissionError, match="invalid"):
        require_real_execution_authorization(RealExecutionAuthorization(), lab_id="cve-001")


def test_pipeline_denies_unauthorized_real_execution_before_analysis_or_commands(monkeypatch):
    calls: list[str] = []
    monkeypatch.setattr(
        "vuln2action.pipeline.run.analyze_cve", lambda *args, **kwargs: calls.append("analysis")
    )
    monkeypatch.setattr(
        "vuln2action.reproduction.executor.subprocess.run",
        lambda *args, **kwargs: calls.append("subprocess"),
    )
    with pytest.raises(PermissionError, match="authorization is missing"):
        run_pipeline(get_sample_cve("CVE-2024-0001"), load_settings(), simulate=False)
    assert calls == []


def test_pipeline_forwards_capability_to_executor(monkeypatch):
    cve = get_sample_cve("CVE-2024-0001")
    _set_generic_auth(monkeypatch)
    capability = issue_real_execution_authorization(cli_opt_in=True, lab_id=cve.lab_id)
    workflow = Workflow(
        cve_id=cve.cve_id,
        provider="rule_based",
        steps=[WorkflowStep(id="s1", action="probe", detail="safe")],
        lab_id=cve.lab_id,
    )
    monkeypatch.setattr(
        "vuln2action.pipeline.run.analyze_cve",
        lambda *args, **kwargs: SimpleNamespace(
            workflow=workflow,
            provider="rule_based",
            contexts=[],
            capec=None,
            capec_note=None,
        ),
    )
    observed: dict[str, object] = {}

    class Executor:
        def __init__(self, **kwargs):
            observed["simulate"] = kwargs["simulate"]

        def execute(self, plan, manifest=None, authorization=None):
            observed["authorization"] = authorization
            return ExecutionResult(simulated=False, completed=False, steps_executed=0)

    monkeypatch.setattr("vuln2action.pipeline.run.ReproductionExecutor", Executor)
    result = run_pipeline(
        cve,
        load_settings(),
        simulate=False,
        execution_authorization=capability,
    )
    assert observed == {"simulate": False, "authorization": capability}
    assert result.result.status is ReproductionStatus.SKIPPED


def _set_generic_auth(monkeypatch) -> None:
    monkeypatch.setenv("V2A_REAL_EXECUTION_AUTHORIZED", "1")


def test_api_reproduction_route_never_accepts_or_forwards_real_authorization(monkeypatch):
    settings = load_settings()
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(settings=settings)))
    observed: dict[str, object] = {}
    monkeypatch.setattr(
        reproduction_route,
        "run_pipeline",
        lambda cve, **kwargs: observed.update(kwargs) or "simulated",
    )
    cve = get_sample_cve("CVE-2024-0001")
    assert reproduction_route.reproduce(cve, request) == "simulated"
    assert observed == {"settings": settings}
    assert "simulate" not in type(cve).model_fields
    settings = settings.model_copy(
        update={
            "pipeline": settings.pipeline.model_copy(
                update={"simulate_execution": False}
            )
        }
    )
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(settings=settings)))
    with pytest.raises(RuntimeError, match="simulation"):
        reproduction_route.reproduce(cve, request)
