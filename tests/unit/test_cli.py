"""CLI contract tests."""

import io
import json
import sys
from types import SimpleNamespace

from vuln2action.cli import main


def test_json_only_output_is_machine_readable(capsys):
    exit_code = main(["--sample", "CVE-2024-0001", "--json-only"])
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert exit_code == 0
    assert payload["result"]["status"] == "SIMULATED"


def test_execute_flag_requires_shared_authorization_and_never_calls_pipeline_without_it(
    monkeypatch, capsys
):
    calls = []
    monkeypatch.delenv("V2A_REAL_EXECUTION_AUTHORIZED", raising=False)
    monkeypatch.setattr("vuln2action.cli.run_pipeline", lambda *args, **kwargs: calls.append(kwargs))
    assert main(["--sample", "CVE-2024-0001", "--execute"]) == 2
    assert "V2A_REAL_EXECUTION_AUTHORIZED=1" in capsys.readouterr().err
    assert calls == []


def test_environment_without_execute_keeps_cli_in_simulation(monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setenv("V2A_REAL_EXECUTION_AUTHORIZED", "1")
    observed = {}

    class Outcome:
        provider = "rule_based"
        result = SimpleNamespace(status=SimpleNamespace(value="SIMULATED"), steps_executed=0)

        @staticmethod
        def to_dict():
            return {"result": {"status": "SIMULATED"}}

    monkeypatch.setattr(
        "vuln2action.cli.run_pipeline",
        lambda cve, **kwargs: (observed.update(kwargs) or Outcome()),
    )
    assert main(["--sample", "CVE-2024-0001", "--json-only"]) == 0
    assert observed["simulate"] is None
    assert observed["execution_authorization"] is None


def test_execute_flag_and_shared_environment_forward_scoped_capability(monkeypatch):
    from types import SimpleNamespace

    from vuln2action.reproduction.authorization import require_real_execution_authorization

    monkeypatch.setenv("V2A_REAL_EXECUTION_AUTHORIZED", "1")
    observed = {}

    class Outcome:
        provider = "rule_based"
        result = SimpleNamespace(status=SimpleNamespace(value="SKIPPED"), steps_executed=0)

        @staticmethod
        def to_dict():
            return {"result": {"status": "SKIPPED"}}

    def fake_pipeline(cve, **kwargs):
        observed.update(kwargs)
        require_real_execution_authorization(
            kwargs["execution_authorization"], lab_id=cve.lab_id
        )
        return Outcome()

    monkeypatch.setattr("vuln2action.cli.run_pipeline", fake_pipeline)
    assert main(["--sample", "CVE-2024-0001", "--execute", "--json-only"]) == 0
    assert observed["simulate"] is False
    assert observed["execution_authorization"] is not None


def test_save_prints_non_ascii_path_without_encoding_error(monkeypatch):
    stream = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    monkeypatch.setattr(sys, "stdout", stream)
    monkeypatch.setattr(
        "vuln2action.cli.save_report",
        lambda *args, **kwargs: SimpleNamespace(run_dir="C:/temp/đồ án/run"),
    )
    exit_code = main(["--sample", "CVE-2024-0001", "--save", "demo"])
    assert exit_code == 0
    assert "run" in stream.buffer.getvalue().decode("utf-8")
