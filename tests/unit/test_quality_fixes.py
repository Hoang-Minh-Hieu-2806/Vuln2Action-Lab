"""Small quality fixes: help, Markdown escaping, API config lifecycle."""

import json
from pathlib import Path

import pytest

from vuln2action.cli import main as cli_main
from vuln2action.evidence import save_report


def test_cli_help_labels_llm_as_configured_api(capsys):
    with pytest.raises(SystemExit) as exc:
        cli_main(["--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "llm (configured API)" in out
    assert "reproduction" not in out.lower()


def test_report_md_escapes_adversarial_values(tmp_path):
    payload = {
        "cve_id": "CVE|`x`<y>\nnext",
        "provider": "provider`x`|y",
        "result": {"status": "SIMULATED"},
        "evidence": {},
    }
    paths = save_report("run|`x`", payload, output_dir=tmp_path)
    text = Path(paths.markdown_path).read_text(encoding="utf-8")
    assert "\\|" in text
    assert "\\`" in text
    assert "&lt;y&gt;" in text
    assert "next" in text.splitlines()[2]
    report = json.loads(Path(paths.json_path).read_text(encoding="utf-8"))
    assert report["cve_id"] == "CVE|`x`<y>\nnext"


def test_results_route_stays_inside_output_dir(tmp_path):
    pytest.importorskip("fastapi")
    from types import SimpleNamespace

    from fastapi.testclient import TestClient

    import api.main as api_main

    output_dir = tmp_path / "output"
    (output_dir / "run-1").mkdir(parents=True)
    (output_dir / "run-1" / "report.json").write_text('{"ok": true}', encoding="utf-8")
    (tmp_path / "report.json").write_text('{"escaped": true}', encoding="utf-8")

    app = api_main.create_app()
    app.state.settings = SimpleNamespace(evidence=SimpleNamespace(output_dir=str(output_dir)))
    client = TestClient(app)
    assert client.get("/results/run-1").json() == {"ok": True}

    from fastapi import HTTPException

    from api.routes.results import read_result

    with pytest.raises(HTTPException) as exc:
        read_result("..", SimpleNamespace(app=app))
    assert exc.value.status_code == 400


def test_api_loads_settings_once_at_app_creation(monkeypatch):
    pytest.importorskip("fastapi")
    import api.main as api_main
    from vuln2action import config

    calls = []
    real = config.load_settings

    def counting(*args, **kwargs):
        calls.append(1)
        return real(*args, **kwargs)

    monkeypatch.setattr(config, "load_settings", counting)
    app = api_main.create_app()
    assert len(calls) == 1
    assert app.state.settings is not None
    assert len(calls) == 1


def test_analysis_api_preserves_retrieved_context(monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    import api.main as api_main
    from vuln2action.domain import RetrievedContext
    from vuln2action.generation import RuleBasedGenerator

    context = RetrievedContext(
        source="CAPEC-66",
        text="SQL injection pattern reference",
        score=0.9,
        backend="test-fixture",
    )
    monkeypatch.setattr(
        "vuln2action.pipeline.analyze.build_contexts_for_cve",
        lambda *args, **kwargs: [context],
    )
    monkeypatch.setattr(
        "vuln2action.pipeline.analyze.get_generator",
        lambda _provider: RuleBasedGenerator(),
    )

    client = TestClient(api_main.create_app())
    response = client.post(
        "/analysis",
        json={"cve_id": "CVE-2024-9999", "description": "SQL injection in a lab fixture"},
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["contexts"] == [context.model_dump(mode="json")]
    assert "CAPEC-66" in payload["workflow"]["context_summary"]
