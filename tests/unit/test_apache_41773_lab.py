from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from vuln2action.config import load_yaml
from vuln2action.connectors.labs import load_lab_manifest
from vuln2action.domain import CveRecord, ExecutionResult, ReproductionStatus
from vuln2action.generation import get_generator
from vuln2action.reproduction.validator import Validator

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "labs" / "cve-2021-41773-apache"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def labctl():
    return _load_module("apache_41773_labctl_test", LAB / "validation" / "labctl.py")


@pytest.fixture
def verifier():
    return _load_module("apache_41773_verifier_test", LAB / "validation" / "verifier.py")


def test_manifest_has_exact_cve_and_local_only_hosts():
    manifest = load_lab_manifest("cve-2021-41773-apache")
    assert manifest.vulnerability_id == "CVE-2021-41773"
    assert manifest.has_patched_counterfactual is True
    assert manifest.allowed_hosts == ["localhost", "127.0.0.1"]


def test_reference_provider_is_fixed_labeled_and_model_free(monkeypatch):
    from vuln2action.generation import base

    monkeypatch.setattr(
        base,
        "load_model_settings",
        lambda: pytest.fail("reference provider must not inspect model configuration"),
    )
    provider = get_generator("reference_workflow")
    cve = CveRecord(
        cve_id="CVE-2021-41773",
        description="local benchmark record",
        cwe=["CWE-22"],
        lab_id="cve-2021-41773-apache",
    )
    first = provider.generate(cve, [])
    second = provider.generate(cve, [])
    assert provider.name == "reference_workflow"
    assert first == second
    assert first.provider == "reference_workflow"
    assert "REFERENCE_WORKFLOW" in first.safety
    assert first.lab_id == "cve-2021-41773-apache"


@pytest.mark.parametrize(
    "cve_id,lab_id",
    [("CVE-2021-41773", "cve-001"), ("CVE-2024-0001", "cve-2021-41773-apache")],
)
def test_reference_provider_rejects_wrong_cve_or_lab(cve_id, lab_id):
    provider = get_generator("reference_workflow")
    with pytest.raises(ValueError):
        provider.generate(CveRecord(cve_id=cve_id, description="test", lab_id=lab_id), [])


def test_existing_rule_based_provider_is_unchanged():
    assert get_generator("rule_based").name == "rule_based"


def test_t5_factory_remains_lazy_and_unloaded():
    provider = get_generator("t5")
    assert provider.name == "t5"
    assert provider.is_loaded is False


def test_digest_inputs_fail_closed_before_any_docker_command(labctl, monkeypatch):
    monkeypatch.setenv("V2A_LAB_RUN_ID", "unit-test-0001")
    monkeypatch.setenv("V2A_LAB_ATTEMPT_TOKEN", "a" * 32)
    monkeypatch.delenv("V2A_APACHE_249_BASE_IMAGE", raising=False)
    monkeypatch.delenv("V2A_APACHE_251_BASE_IMAGE", raising=False)
    monkeypatch.delenv("V2A_VERIFIER_BASE_IMAGE", raising=False)
    monkeypatch.setattr(
        labctl.subprocess,
        "run",
        lambda *args, **kwargs: pytest.fail("Docker subprocess must not run without digests"),
    )
    assert labctl.command_up() == 2


def test_mutable_image_tag_is_rejected(labctl, monkeypatch):
    monkeypatch.setenv("V2A_APACHE_249_BASE_IMAGE", "httpd:2.4.49")
    monkeypatch.setenv("V2A_APACHE_251_BASE_IMAGE", "httpd:2.4.51")
    monkeypatch.setenv("V2A_VERIFIER_BASE_IMAGE", "python:3.12")
    with pytest.raises(labctl.LabError, match="immutable"):
        labctl._base_images()


def test_digest_input_rejects_whitespace_or_yaml_like_prefix(labctl, monkeypatch):
    monkeypatch.setenv("V2A_APACHE_249_BASE_IMAGE", "apache\nlabels: injected@sha256:" + "1" * 64)
    monkeypatch.setenv("V2A_APACHE_251_BASE_IMAGE", "apache@sha256:" + "2" * 64)
    monkeypatch.setenv("V2A_VERIFIER_BASE_IMAGE", "python@sha256:" + "3" * 64)
    with pytest.raises(labctl.LabError, match="immutable"):
        labctl._base_images()


def test_duplicate_run_namespace_is_refused(labctl, monkeypatch):
    monkeypatch.setenv("V2A_LAB_RUN_ID", "unit-test-0001")
    monkeypatch.setattr(labctl, "_resource_ids", lambda _: [])
    monkeypatch.setattr(
        labctl,
        "_docker",
        lambda *args, **kwargs: subprocess.CompletedProcess(args, 0, "existing-image-id", ""),
    )
    with pytest.raises(labctl.LabError, match="duplicate run ID"):
        labctl._assert_no_existing_resources()


def test_teardown_refuses_resources_from_another_attempt(labctl, monkeypatch):
    monkeypatch.setenv("V2A_LAB_RUN_ID", "unit-test-0001")
    monkeypatch.setenv("V2A_LAB_ATTEMPT_TOKEN", "a" * 32)
    monkeypatch.setenv("V2A_APACHE_249_BASE_IMAGE", "httpd@sha256:" + "1" * 64)
    monkeypatch.setenv("V2A_APACHE_251_BASE_IMAGE", "httpd@sha256:" + "2" * 64)
    monkeypatch.setenv("V2A_VERIFIER_BASE_IMAGE", "python@sha256:" + "3" * 64)
    monkeypatch.setattr(
        labctl, "_resource_ids", lambda kind: ["old-container"] if kind == "container" else []
    )
    monkeypatch.setattr(
        labctl,
        "_inspect_json",
        lambda *_: [
            {
                "Config": {
                    "Labels": {
                        "v2a.lab_id": labctl.LAB_ID,
                        "v2a.run_id": "unit-test-0001",
                        "v2a.attempt_token": "b" * 32,
                    }
                }
            }
        ],
    )
    monkeypatch.setattr(
        labctl,
        "_compose",
        lambda *args, **kwargs: pytest.fail("must not teardown another invocation"),
    )
    with pytest.raises(labctl.LabError, match="another invocation"):
        labctl._verify_ownership()


def test_verifier_pass_requires_both_distinct_target_observations(verifier, monkeypatch):
    marker = b"inert synthetic canary"
    marker_hash = hashlib.sha256(marker).hexdigest()

    def request(url):
        if url.endswith("/"):
            return (403, b"")
        if url.startswith("http://vulnerable:"):
            return (200, marker)
        return (404, b"")

    monkeypatch.setattr(verifier, "_request", request)
    result = verifier.verify_pair({"vulnerable": marker_hash, "patched": marker_hash})
    assert result["status"] == "PASS"
    assert set(result["observations"]) == {"vulnerable", "patched"}


def test_timeout_is_not_treated_as_patched(verifier, monkeypatch):
    monkeypatch.setattr(verifier, "STARTUP_TIMEOUT_SECONDS", 0)
    monkeypatch.setattr(verifier.time, "sleep", lambda _: None)
    result = verifier.verify_pair({"vulnerable": "a" * 64, "patched": "b" * 64})
    assert result["status"] == "ERROR"
    assert result["observations"]["patched"]["available"] is False


def test_patched_canary_observation_is_a_failure(verifier, monkeypatch):
    marker = b"synthetic canary"
    marker_hash = hashlib.sha256(marker).hexdigest()

    def request(url):
        if url.endswith("/"):
            return (403, b"")
        return (200, marker)

    monkeypatch.setattr(verifier, "_request", request)
    result = verifier.verify_pair({"vulnerable": marker_hash, "patched": marker_hash})
    assert result["status"] == "FAIL"


def test_canary_hash_mismatch_is_not_a_pass(verifier, monkeypatch):
    marker = b"synthetic canary"
    monkeypatch.setattr(
        verifier,
        "_request",
        lambda url: (403, b"") if url.endswith("/") else (200, marker),
    )
    result = verifier.verify_pair({"vulnerable": "0" * 64, "patched": "1" * 64})
    assert result["status"] == "FAIL"


def _prepared_controller(
    labctl, monkeypatch, *, vulnerable_version="2.4.49", config_mismatch=False
):
    monkeypatch.setenv("V2A_LAB_RUN_ID", "unit-test-0001")
    monkeypatch.setenv("V2A_LAB_ATTEMPT_TOKEN", "a" * 32)
    monkeypatch.setenv("V2A_APACHE_249_BASE_IMAGE", "httpd@sha256:" + "1" * 64)
    monkeypatch.setenv("V2A_APACHE_251_BASE_IMAGE", "httpd@sha256:" + "2" * 64)
    monkeypatch.setenv("V2A_VERIFIER_BASE_IMAGE", "python@sha256:" + "3" * 64)
    config = (LAB / "target" / "httpd.conf").read_text(encoding="utf-8")
    marker = b"inert-canary"
    rows = {
        "vulnerable": {
            "Config": {
                "Labels": {
                    "v2a.lab_id": labctl.LAB_ID,
                    "v2a.run_id": "unit-test-0001",
                    "v2a.target_role": "vulnerable",
                }
            },
            "State": {"Status": "running", "ExitCode": 0},
            "Image": "sha256:" + "a" * 64,
            "_id": "vuln-id",
        },
        "patched": {
            "Config": {
                "Labels": {
                    "v2a.lab_id": labctl.LAB_ID,
                    "v2a.run_id": "unit-test-0001",
                    "v2a.target_role": "patched",
                }
            },
            "State": {"Status": "running", "ExitCode": 0},
            "Image": "sha256:" + "b" * 64,
            "_id": "patch-id",
        },
    }
    monkeypatch.setattr(labctl, "_service_container", lambda service: rows[service])

    def exec_target(container_id, *command, **kwargs):
        role = "vulnerable" if container_id == "vuln-id" else "patched"
        if command[-1] == "-v":
            version = vulnerable_version if role == "vulnerable" else "2.4.51"
            return f"Server version: Apache/{version} (Unix)"
        if command[-1] == "/usr/local/apache2/conf/httpd.conf":
            return config + ("# mismatch\n" if config_mismatch and role == "patched" else "")
        return marker.decode()

    monkeypatch.setattr(labctl, "_exec", exec_target)
    result = {
        "status": "PASS",
        "reason": "expected",
        "verification_method": "fixed synthetic-canary HTTP comparison v1",
        "observations": {
            "vulnerable": {"health_status": 403, "probe_status": 200, "canary_observed": True},
            "patched": {"health_status": 403, "probe_status": 404, "canary_observed": False},
        },
    }
    output = "V2A_VALIDATION_JSON:" + json.dumps(result)
    monkeypatch.setattr(
        labctl,
        "_compose",
        lambda *args, **kwargs: subprocess.CompletedProcess(args, 0, output, ""),
    )
    monkeypatch.setattr(
        labctl,
        "_docker",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args,
            0,
            json.dumps([{"Id": "sha256:" + "c" * 64}]) if args[:2] == ("image", "inspect") else "",
            "",
        ),
    )


def test_controller_version_mismatch_cannot_pass(labctl, monkeypatch, capsys):
    _prepared_controller(labctl, monkeypatch, vulnerable_version="2.4.50")
    assert labctl.command_validate() == 0
    output = capsys.readouterr().out.strip()
    assert json.loads(output.split("V2A_VALIDATION_JSON:", 1)[1])["status"] == "INCONCLUSIVE"


def test_controller_configuration_mismatch_cannot_pass(labctl, monkeypatch, capsys):
    _prepared_controller(labctl, monkeypatch, config_mismatch=True)
    assert labctl.command_validate() == 0
    output = capsys.readouterr().out.strip()
    assert json.loads(output.split("V2A_VALIDATION_JSON:", 1)[1])["status"] == "INCONCLUSIVE"


def test_controller_missing_canary_cannot_pass(labctl, monkeypatch, capsys):
    _prepared_controller(labctl, monkeypatch)
    original = labctl._exec

    def missing_canary(container_id, *command, **kwargs):
        if command[-1] == "/srv/v2a-canary/token":
            return ""
        return original(container_id, *command, **kwargs)

    monkeypatch.setattr(labctl, "_exec", missing_canary)
    assert labctl.command_validate() == 0
    output = capsys.readouterr().out.strip()
    assert json.loads(output.split("V2A_VALIDATION_JSON:", 1)[1])["status"] == "INCONCLUSIVE"


def test_controller_rejects_one_target_verifier_result(labctl, monkeypatch, capsys):
    _prepared_controller(labctl, monkeypatch)
    only_one = {
        "status": "PASS",
        "observations": {"vulnerable": {"probe_status": 200, "canary_observed": True}},
    }
    monkeypatch.setattr(
        labctl,
        "_compose",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args, 0, "V2A_VALIDATION_JSON:" + json.dumps(only_one), ""
        ),
    )
    assert labctl.command_validate() == 0
    output = capsys.readouterr().out.strip()
    assert json.loads(output.split("V2A_VALIDATION_JSON:", 1)[1])["status"] == "INCONCLUSIVE"


def test_inconclusive_remains_skipped_in_existing_validator():
    execution = ExecutionResult(
        simulated=False,
        completed=False,
        validation={"status": "INCONCLUSIVE", "reason": "one target missing"},
    )
    result = Validator().validate("CVE-2021-41773", "cve-2021-41773-apache", execution)
    assert result.status is ReproductionStatus.SKIPPED
    assert result.evidence["validation"]["status"] == "INCONCLUSIVE"


def test_target_unavailable_is_error_not_patched_evidence(labctl, monkeypatch, capsys):
    monkeypatch.setenv("V2A_LAB_RUN_ID", "unit-test-0001")
    monkeypatch.setenv("V2A_LAB_ATTEMPT_TOKEN", "a" * 32)
    monkeypatch.setenv("V2A_APACHE_249_BASE_IMAGE", "httpd@sha256:" + "1" * 64)
    monkeypatch.setenv("V2A_APACHE_251_BASE_IMAGE", "httpd@sha256:" + "2" * 64)
    monkeypatch.setenv("V2A_VERIFIER_BASE_IMAGE", "python@sha256:" + "3" * 64)
    monkeypatch.setattr(
        labctl,
        "_service_container",
        lambda _: (_ for _ in ()).throw(labctl.LabError("target missing")),
    )
    assert labctl.command_validate() == 2
    output = capsys.readouterr().out.strip()
    assert json.loads(output.split("V2A_VALIDATION_JSON:", 1)[1])["status"] == "ERROR"


def test_startup_failure_is_bounded_and_reported(labctl, monkeypatch, capsys):
    monkeypatch.setenv("V2A_LAB_RUN_ID", "unit-test-0001")
    monkeypatch.setenv("V2A_LAB_ATTEMPT_TOKEN", "a" * 32)
    monkeypatch.setenv("V2A_APACHE_249_BASE_IMAGE", "httpd@sha256:" + "1" * 64)
    monkeypatch.setenv("V2A_APACHE_251_BASE_IMAGE", "httpd@sha256:" + "2" * 64)
    monkeypatch.setenv("V2A_VERIFIER_BASE_IMAGE", "python@sha256:" + "3" * 64)
    monkeypatch.setattr(labctl, "_assert_no_existing_resources", lambda: None)
    monkeypatch.setattr(
        labctl,
        "_compose",
        lambda *args, **kwargs: subprocess.CompletedProcess(args, 1, "", "mock build failure"),
    )
    assert labctl.command_up() == 2
    assert "image build failed" in capsys.readouterr().err


def test_success_evidence_contains_both_targets_and_hashes(labctl, monkeypatch, capsys):
    _prepared_controller(labctl, monkeypatch)
    assert labctl.command_validate() == 0
    output = capsys.readouterr().out.strip()
    payload = json.loads(output.split("V2A_VALIDATION_JSON:", 1)[1])
    assert payload["status"] == "PASS"
    assert set(payload["targets"]) == {"vulnerable", "patched"}
    assert payload["targets"]["vulnerable"]["version"] == "2.4.49"
    assert payload["targets"]["patched"]["version"] == "2.4.51"
    assert payload["verifier_image"]["image_id"] == "sha256:" + "c" * 64
    assert len(payload["evidence_artifacts"]) == 6
    assert payload["teardown_status"] == "PENDING_EXECUTOR_TEARDOWN"


def test_evidence_hashes_are_real_and_lab_local(labctl):
    rows = labctl._evidence_hashes()
    assert {row["path"] for row in rows} == {
        "lab.yaml",
        "docker-compose.yml",
        "target/httpd.conf",
        "target/Dockerfile",
        "validation/Dockerfile",
        "validation/verifier.py",
    }
    config = next(row for row in rows if row["path"] == "target/httpd.conf")
    assert config["sha256"] == hashlib.sha256((LAB / config["path"]).read_bytes()).hexdigest()


def test_compose_is_internal_and_has_no_host_mount_or_published_port():
    compose = load_yaml(LAB / "docker-compose.yml")
    assert compose["networks"]["lab"]["internal"] is True
    for service in compose["services"].values():
        assert "ports" not in service
        assert "volumes" not in service
        assert service.get("privileged", False) is False
        assert service["cap_drop"] == ["ALL"]
        assert service["read_only"] is True
        assert "no-new-privileges:true" in service["security_opt"]


def test_httpd_config_limits_explicit_access_to_lab_canary():
    config = (LAB / "target" / "httpd.conf").read_text(encoding="utf-8")
    assert "<Directory />\n    Require all denied\n</Directory>" in config
    assert 'Alias "/assets/"' in config
    assert '<Directory "/srv/v2a-canary">' in config
    assert "LoadModule cgi_module" not in config


def test_teardown_failure_is_reported_without_running_docker(labctl, monkeypatch, capsys):
    monkeypatch.setenv("V2A_LAB_RUN_ID", "unit-test-0001")
    monkeypatch.setenv("V2A_LAB_ATTEMPT_TOKEN", "a" * 32)
    monkeypatch.setenv("V2A_APACHE_249_BASE_IMAGE", "httpd@sha256:" + "1" * 64)
    monkeypatch.setenv("V2A_APACHE_251_BASE_IMAGE", "httpd@sha256:" + "2" * 64)
    monkeypatch.setenv("V2A_VERIFIER_BASE_IMAGE", "python@sha256:" + "3" * 64)
    monkeypatch.setattr(labctl, "_verify_ownership", lambda: None)
    monkeypatch.setattr(
        labctl,
        "_compose",
        lambda *args, **kwargs: subprocess.CompletedProcess(args, 1, "", "mock teardown failure"),
    )
    assert labctl.command_down() == 2
    assert "teardown failed" in capsys.readouterr().err


def test_simulated_runner_uses_local_record_and_never_claims_runtime_pass(monkeypatch, tmp_path):
    from scripts import run_apache_cve_lab as runner

    class Outcome:
        provider = "reference_workflow"
        cve_id = "CVE-2021-41773"
        execution = SimpleNamespace(
            simulated=True, log=["[SIM] verify"], error=None, validation=None
        )
        result = SimpleNamespace(status=SimpleNamespace(value=ReproductionStatus.SIMULATED.value))

        @staticmethod
        def to_dict():
            return {
                "cve_id": "CVE-2021-41773",
                "provider": "reference_workflow",
                "result": {"status": "SIMULATED"},
                "execution": {"simulated": True},
            }

    observed = {}
    monkeypatch.setattr(
        runner,
        "run_pipeline",
        lambda cve, **kwargs: observed.update(cve=cve, kwargs=kwargs) or Outcome(),
    )
    monkeypatch.setattr(
        runner,
        "save_report",
        lambda run_id, payload, output_dir: SimpleNamespace(run_dir=str(tmp_path / run_id)),
    )
    payload, report_dir = runner.run("CVE-2021-41773", "unit-test-0001")
    assert observed["cve"].lab_id == "cve-2021-41773-apache"
    assert observed["kwargs"]["provider"] == "reference_workflow"
    assert observed["kwargs"]["backend"] == "keyword"
    assert observed["kwargs"]["simulate"] is True
    assert payload["run_metadata"]["workflow_source"] == "REFERENCE_WORKFLOW"
    assert payload["run_metadata"]["report_classification"] == "IMPLEMENTATION_NOT_RUNTIME_VERIFIED"
    assert report_dir.name == "apache-cve-41773-unit-test-0001"


def test_runner_requires_both_opt_ins_before_real_execution(monkeypatch):
    from scripts import run_apache_cve_lab as runner

    monkeypatch.delenv(runner.RUNTIME_AUTH, raising=False)
    monkeypatch.delenv("V2A_REAL_EXECUTION_AUTHORIZED", raising=False)
    calls = []
    monkeypatch.setattr(runner, "run", lambda *args, **kwargs: calls.append((args, kwargs)))
    assert runner.main(["--execute", "--run-id", "unit-test-0001"]) == 2
    assert calls == []


def test_runner_passes_scoped_capability_only_after_cli_and_environment_opt_ins(monkeypatch):
    from scripts import run_apache_cve_lab as runner
    from vuln2action.reproduction.authorization import require_real_execution_authorization

    monkeypatch.setenv(runner.RUNTIME_AUTH, "1")
    monkeypatch.setenv("V2A_REAL_EXECUTION_AUTHORIZED", "1")
    observed = {}

    def fake_run(cve_id, run_id, authorization=None):
        require_real_execution_authorization(authorization, lab_id=runner.LAB_ID)
        observed.update(cve_id=cve_id, run_id=run_id, authorization=authorization)
        return (
            {
                "cve_id": runner.CVE_ID,
                "provider": "reference_workflow",
                "result": {"status": "SIMULATED"},
                "run_metadata": {"report_classification": "REAL_CVE_E2E_NOT_PASS"},
            },
            Path("unused"),
        )

    monkeypatch.setattr(runner, "run", fake_run)
    assert runner.main(["--execute", "--run-id", "unit-test-0001"]) == 0
    assert observed["cve_id"] == runner.CVE_ID
    assert observed["run_id"] == "unit-test-0001"
    assert observed["authorization"] is not None


def test_apache_environment_without_execute_does_not_issue_capability(monkeypatch):
    from scripts import run_apache_cve_lab as runner

    monkeypatch.setenv(runner.RUNTIME_AUTH, "1")
    calls = []

    def fake_run(cve_id, run_id, authorization=None):
        calls.append(authorization)
        return (
            {
                "cve_id": runner.CVE_ID,
                "provider": "reference_workflow",
                "result": {"status": "SIMULATED"},
                "run_metadata": {"report_classification": "IMPLEMENTATION_NOT_RUNTIME_VERIFIED"},
            },
            Path("unused"),
        )

    monkeypatch.setattr(runner, "run", fake_run)
    assert runner.main(["--run-id", "unit-test-0001"]) == 0
    assert calls == [None]


def test_runner_rejects_other_cve(monkeypatch):
    from scripts import run_apache_cve_lab as runner

    with pytest.raises(ValueError, match="accepts only CVE-2021-41773"):
        runner.run("CVE-2021-44228", "unit-test-0001")


def test_runtime_pass_requires_complete_provenance():
    from scripts import run_apache_cve_lab as runner

    config_hash = "a" * 64
    targets = {
        "vulnerable": {
            "version": "2.4.49",
            "image_reference": "httpd@sha256:" + "1" * 64,
            "image_id": "sha256:" + "2" * 64,
            "configuration_sha256": config_hash,
            "canary_identity": "b" * 16,
            "canary_sha256": "b" * 64,
            "container_status": "running",
            "container_exit_status": 0,
        },
        "patched": {
            "version": "2.4.51",
            "image_reference": "httpd@sha256:" + "3" * 64,
            "image_id": "sha256:" + "4" * 64,
            "configuration_sha256": config_hash,
            "canary_identity": "c" * 16,
            "canary_sha256": "c" * 64,
            "container_status": "running",
            "container_exit_status": 0,
        },
    }
    validation = {
        "status": "PASS",
        "lab_id": runner.LAB_ID,
        "cve_id": runner.CVE_ID,
        "workflow_source": "REFERENCE_WORKFLOW",
        "run_id": "unit-test-0001",
        "teardown_status": "SUCCEEDED",
        "timestamp": "2026-12-18T00:00:00Z",
        "verification_method": "fixed synthetic-canary HTTP comparison v1",
        "verifier_exit_status": 0,
        "bounded_logs": {"verifier": "", "vulnerable": "", "patched": ""},
        "verifier_image": {
            "image_reference": "python@sha256:" + "5" * 64,
            "image_id": "sha256:" + "6" * 64,
        },
        "targets": targets,
        "observations": {
            "vulnerable": {
                "health_status": 200,
                "probe_status": 200,
                "canary_observed": True,
                "canary_sha256": "b" * 64,
            },
            "patched": {"health_status": 200, "probe_status": 404, "canary_observed": False},
        },
        "evidence_artifacts": [
            {"path": path, "sha256": "d" * 64}
            for path in (
                "lab.yaml",
                "docker-compose.yml",
                "target/httpd.conf",
                "target/Dockerfile",
                "validation/Dockerfile",
                "validation/verifier.py",
            )
        ],
    }
    assert runner._complete_dual_target_pass(validation, "unit-test-0001")
    del validation["evidence_artifacts"]
    assert not runner._complete_dual_target_pass(validation, "unit-test-0001")


def test_runner_rejects_duplicate_saved_run_id(monkeypatch):
    from scripts import run_apache_cve_lab as runner

    class Outcome:
        provider = "reference_workflow"
        cve_id = "CVE-2021-41773"
        execution = SimpleNamespace(simulated=True, log=[], error=None, validation=None)
        result = SimpleNamespace(status=SimpleNamespace(value="SIMULATED"))

        @staticmethod
        def to_dict():
            return {
                "cve_id": "CVE-2021-41773",
                "provider": "reference_workflow",
                "result": {"status": "SIMULATED"},
                "execution": {"simulated": True},
            }

    monkeypatch.setattr(runner, "run_pipeline", lambda *args, **kwargs: Outcome())
    monkeypatch.setattr(
        runner,
        "save_report",
        lambda *args, **kwargs: (_ for _ in ()).throw(FileExistsError("duplicate")),
    )
    with pytest.raises(FileExistsError, match="duplicate"):
        runner.run("CVE-2021-41773", "unit-test-0001")
