from pathlib import Path

import pytest

pytest.importorskip("flask")
pytest.importorskip("fastapi")

from types import ModuleType
from unittest.mock import Mock

from fastapi.testclient import TestClient

from vuln2action.mapping.shared_capec import RANKING_METHODS


@pytest.fixture(scope="module", params=RANKING_METHODS)
def clients(tmp_path_factory, request):
    import builtins
    import importlib
    import sys

    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("V2A_CAPEC_RANKING_METHOD", request.param)
        patch.setenv("V2A_ENABLE_NVD_LOOKUP", "false")
        patch.setenv("HF_HUB_OFFLINE", "1")
        patch.setenv("TRANSFORMERS_OFFLINE", "1")
        import os
        import socket
        import subprocess

        network = Mock(side_effect=AssertionError("External network forbidden"))
        execution = Mock(side_effect=AssertionError("Process execution forbidden"))
        original_connect = socket.socket.connect

        def guarded_connect(sock, address):
            # Windows asyncio builds its internal socketpair over loopback.
            if isinstance(address, tuple) and address[0] in {"127.0.0.1", "::1"}:
                return original_connect(sock, address)
            return network(address)

        patch.setattr(socket.socket, "connect", guarded_connect)
        patch.setattr(socket, "create_connection", network)
        patch.setattr(subprocess, "Popen", execution)
        patch.setattr(os, "system", execution)
        forbidden = Mock(side_effect=AssertionError("T5 constructor/load/inference forbidden"))
        t5 = ModuleType("vuln2action.generation.t5")
        t5.T5Generator = forbidden
        t5.checkpoint_provenance = forbidden
        patch.setitem(sys.modules, t5.__name__, t5)
        original_import = builtins.__import__

        def guarded_import(name, *args, **kwargs):
            if name.split(".")[0] in {"torch", "transformers", "sentence_transformers", "gensim"}:
                raise AssertionError(f"Model library import forbidden: {name}")
            return original_import(name, *args, **kwargs)

        patch.setattr(builtins, "__import__", guarded_import)
        pipeline = importlib.import_module("vuln2action.pipeline.analyze")
        from vuln2action.generation.rule_based import RuleBasedGenerator

        injected_generator = RuleBasedGenerator()
        patch.setattr(pipeline, "get_generator", lambda _: injected_generator)
        patch.setattr(pipeline, "build_contexts_for_cve", lambda *a, **kw: [])
        from api.main import create_app as create_fastapi_app
        from gui.app import create_app as create_flask_app

        root = Path(__file__).resolve().parents[2]
        flask_app = create_flask_app(
            root / "data" / "processed" / "reproduction",
            capec_ranking_method=request.param,
            checkpoint_path=tmp_path_factory.mktemp("capec-contract") / "absent-checkpoint",
            enable_nvd_lookup=False,
            enable_generation=False,
        )
        yield flask_app.test_client(), TestClient(create_fastapi_app())
        forbidden.assert_not_called()
        network.assert_not_called()
        execution.assert_not_called()


@pytest.mark.parametrize(
    "cve_id",
    [
        "CVE-2021-44228",
        "CVE-2017-5638",
        "CVE-2014-6271",
        "CVE-2022-22965",
        "CVE-2099-12345",
        "CVE-2024-0001",
        "CVE-2024-0002",
        "CVE-2024-0003",
    ],
)
def test_flask_fastapi_share_candidates_ranking_and_source(clients, cve_id):
    flask_client, fastapi_client = clients
    flask_response = flask_client.get(f"/api/analyze?cve_id={cve_id}")
    fastapi_response = fastapi_client.get(f"/analysis/resolve/{cve_id}")
    assert flask_response.status_code == fastapi_response.status_code
    if flask_response.status_code != 200:
        assert (
            flask_response.get_json()["error_code"] == fastapi_response.json()["detail"]["status"]
        )
        return

    flask_payload = flask_response.get_json()
    fastapi_payload = fastapi_response.json()
    for payload in (flask_payload, fastapi_payload):
        assert not Path(payload["resolution"]["source_uri"]).is_absolute()
    flask_selection = flask_payload["capec_selection"]
    fastapi_selection = fastapi_payload["capec_selection"]
    assert (
        flask_selection["ranking_method"]
        == fastapi_selection["ranking_method"]
        == fastapi_client.app.state.capec_ranking_method
    )
    assert flask_selection["candidate_count"] == fastapi_selection["candidate_count"]
    assert [row["capec_id"] for row in flask_selection["results"]] == [
        row["capec_id"] for row in fastapi_selection["results"]
    ]
    assert (
        flask_selection["source_provenance"]["source_sha256"]
        == fastapi_selection["source_provenance"]["source_sha256"]
    )
    assert flask_selection["status"] == fastapi_selection["status"]
    required = {
        "status",
        "message",
        "ranking_method",
        "candidate_count",
        "results",
        "source_provenance",
        "warnings",
        "limitations",
    }
    assert required <= flask_selection.keys()
    assert required <= fastapi_selection.keys()
    assert {
        "candidates",
        "generation_status",
        "capec_mapping",
        "weakness_mapping",
    } <= flask_payload.keys()
    assert {"workflow", "contexts", "capec_mapping", "cwe_mapping"} <= fastapi_payload.keys()
    for a, b in zip(flask_selection["results"], fastapi_selection["results"], strict=True):
        assert a["score"] == pytest.approx(b["score"], abs=1e-12)
        assert a["status"] == b["status"]
        assert a["related_cwe_ids"] == b["related_cwe_ids"]
        assert a["relationship_evidence"] == b["relationship_evidence"]
        assert a["explanation"] == b["explanation"]
    assert all(
        row["relationship_source"] == "MITRE CAPEC XML Related_Weakness"
        for row in flask_selection["results"]
    )


def test_direct_mapping_remains_distinct_and_capec_is_indirect(clients):
    flask_client, fastapi_client = clients
    flask = flask_client.get("/api/analyze?cve_id=CVE-2021-44228").get_json()
    fastapi = fastapi_client.get("/analysis/resolve/CVE-2021-44228").json()
    assert flask["exploitdb"]["direct_cve_mapping"] == fastapi["exploitdb"]["direct_cve_mapping"]
    assert flask["capec_mapping"]["kind"] == "indirect_cwe_to_capec_prediction"
    assert fastapi["capec_mapping"]["kind"] == "indirect_cwe_to_capec_prediction"


def test_unavailable_api_service_does_not_reload_default_catalog(clients, monkeypatch):
    from vuln2action.mapping.shared_capec import RelationshipCatalog

    _, client = clients
    state = client.app.state
    previous_service, previous_error = state.capec_service, state.capec_service_error

    def forbidden_reload(*args, **kwargs):
        raise AssertionError("Unavailable configured service must not reload a default")

    monkeypatch.setattr(RelationshipCatalog, "load", forbidden_reload)
    state.capec_service = None
    state.capec_service_error = "Configured source unavailable"
    try:
        response = client.get("/analysis/resolve/CVE-2021-44228")
        assert response.status_code == 200
        payload = response.json()
        assert payload["capec_selection"]["status"] == "SOURCE_UNAVAILABLE"
        assert payload["capec_selection"]["results"] == []
        assert payload["capec_mapping"]["selected_capec_id"] is None
    finally:
        state.capec_service, state.capec_service_error = previous_service, previous_error


@pytest.mark.parametrize("failure", [FileNotFoundError, ValueError])
def test_both_apis_report_unavailable_source(clients, monkeypatch, tmp_path, failure):
    from api.main import create_app as fastapi_factory
    from gui.app import create_app as flask_factory
    from vuln2action.mapping.shared_capec import RelationshipCatalog

    def fail(*a, **kw):
        raise failure("private path must not reach response")

    monkeypatch.setattr(RelationshipCatalog, "load", fail)
    flask = flask_factory(
        checkpoint_path=tmp_path / "missing", enable_nvd_lookup=False, enable_generation=False
    ).test_client()
    fastapi = TestClient(fastapi_factory())
    a = flask.get("/api/analyze?cve_id=CVE-2021-44228").get_json()
    b = fastapi.get("/analysis/resolve/CVE-2021-44228").json()
    assert a["capec_selection"]["status"] == "SOURCE_UNAVAILABLE"
    assert b["capec_selection"]["status"] == "SOURCE_UNAVAILABLE"
    assert a["capec_selection"]["results"] == b["capec_selection"]["results"] == []
    assert "private path" not in str(a["capec_selection"])
    assert "private path" not in str(b["capec_selection"])
    assert a["capec_mapping"]["status"] == b["capec_mapping"]["status"] == "SOURCE_UNAVAILABLE"
    posted = fastapi.post(
        "/analysis",
        json={"cve_id": "CVE-2024-0001", "description": "SQL injection", "cwe": ["CWE-89"]},
    )
    assert posted.status_code == 200
    assert posted.json()["capec_selection"]["status"] == "SOURCE_UNAVAILABLE"
    assert posted.json()["capec"] is None


def test_t5_isolation_even_with_discoverable_checkpoint(clients, tmp_path, monkeypatch):
    import gui.app as gui_module
    from gui.app import create_app

    (tmp_path / "model.safetensors").write_bytes(b"test marker, not model weights")
    monkeypatch.setenv("V2A_GUI_CHECKPOINT", str(tmp_path))
    monkeypatch.setattr(gui_module, "DEFAULT_T5_CHECKPOINT", tmp_path)
    injected = Mock()
    app = create_app(enable_generation=False, generator=injected, enable_nvd_lookup=False)
    client = app.test_client()
    assert client.get("/").status_code == 200
    assert client.get("/api/analyze?cve_id=CVE-2021-44228").status_code == 200
    assert client.get("/api/analyze?cve_id=invalid").status_code == 422
    injected.generate_flow.assert_not_called()
    assert not injected.mock_calls


def test_different_method_ids_preserve_pool_without_requiring_equal_scores(clients):
    flask, fastapi = clients
    service = flask.application.config["CAPEC_SERVICE"]
    api_service = fastapi.app.state.capec_service
    from vuln2action.mapping.shared_capec import RANKING_METHODS

    for method in RANKING_METHODS:
        a = service.select_for_cwes(["CWE-89"], "SQL injection", method=method)
        other = RANKING_METHODS[(RANKING_METHODS.index(method) + 1) % len(RANKING_METHODS)]
        b = api_service.select_for_cwes(["CWE-89"], "SQL injection", method=other)
        assert a.ranking_method != b.ranking_method
        assert {row["capec_id"] for row in a.results} == {row["capec_id"] for row in b.results}


@pytest.fixture(scope="module")
def different_method_flask(clients):
    from gui.app import create_app

    method = clients[1].app.state.capec_ranking_method
    other = RANKING_METHODS[(RANKING_METHODS.index(method) + 1) % len(RANKING_METHODS)]
    return create_app(
        capec_ranking_method=other, enable_generation=False, enable_nvd_lookup=False
    ).test_client()


@pytest.mark.parametrize(
    "cve_id",
    [
        "CVE-2021-44228",
        "CVE-2017-5638",
        "CVE-2014-6271",
        "CVE-2022-22965",
        "CVE-2099-12345",
        "CVE-2024-0001",
        "CVE-2024-0002",
        "CVE-2024-0003",
    ],
)
def test_cross_api_different_methods(clients, different_method_flask, cve_id):
    a = different_method_flask.get(f"/api/analyze?cve_id={cve_id}")
    b = clients[1].get(f"/analysis/resolve/{cve_id}")
    assert a.status_code == b.status_code
    if cve_id == "CVE-2099-12345":
        assert a.status_code == 404
        return
    left, right = a.get_json()["capec_selection"], b.json()["capec_selection"]
    assert left["ranking_method"] != right["ranking_method"]
    assert left["candidate_count"] == right["candidate_count"]
    assert {r["capec_id"] for r in left["results"]} == {r["capec_id"] for r in right["results"]}
    assert left["source_provenance"] == right["source_provenance"]


@pytest.mark.parametrize(
    "cwes, description", [([], "SQL injection"), (["CWE-99999"], "odd"), (["CWE-89"], "")]
)
def test_post_missing_data_contract(clients, cwes, description):
    _, fastapi = clients
    response = fastapi.post(
        "/analysis", json={"cve_id": "CVE-2024-0001", "description": description, "cwe": cwes}
    )
    if not description:
        assert response.status_code == 422  # Preserve CveRecord's existing validation.
        return
    assert response.status_code == 200
    selection = response.json()["capec_selection"]
    assert selection["ranking_method"] == fastapi.app.state.capec_ranking_method
    if not cwes or cwes == ["CWE-99999"]:
        assert selection["status"] == "MAPPING_UNAVAILABLE"
        assert selection["results"] == []
    else:
        assert selection["candidate_count"] > 0
        assert all(row["score"] == 0.0 for row in selection["results"])
