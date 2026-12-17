"""Phase D.1 GUI remediation tests (no T5 load, no network, no child processes)."""

from __future__ import annotations

import builtins
import sys
import types
from pathlib import Path

import pytest

pytest.importorskip("flask")

import gui.app as gui_app
from gui.app import create_app

ROOT = Path(__file__).resolve().parents[2]
DATASET = ROOT / "data" / "processed" / "reproduction"
TEMPLATE = ROOT / "gui" / "templates" / "index.html"
STYLE = ROOT / "gui" / "static" / "style.css"
SCRIPT = ROOT / "gui" / "static" / "app.js"
GUI_DOC = ROOT / "docs" / "gui-report-vi.md"


@pytest.fixture(scope="module")
def local_app():
    return create_app(DATASET, enable_generation=False)


@pytest.fixture(scope="module")
def local_client(local_app):
    return local_app.test_client()


def _spy_t5_module(monkeypatch: pytest.MonkeyPatch, *, fail_on_construct: bool = False):
    state: dict[str, object] = {"constructed": [], "provenance_calls": []}

    class SpyT5Generator:
        def __init__(self, checkpoint):
            if fail_on_construct:
                raise AssertionError("T5Generator must not be constructed")
            self.checkpoint = str(checkpoint)
            self.calls = 0
            state["constructed"].append(str(checkpoint))

        def generate_flow(self, cve, contexts):
            self.calls += 1
            return types.SimpleNamespace(
                steps=[
                    {
                        "phase": "Explore",
                        "description": "spy generated survey",
                        "techniques": ["Spidering"],
                    }
                ]
            )

    def fake_provenance(checkpoint_id):
        state["provenance_calls"].append(str(checkpoint_id))
        return {
            "checkpoint_id": str(checkpoint_id),
            "sha256": "0" * 64,
            "status": "VERIFIED",
        }

    module = types.ModuleType("vuln2action.generation.t5")
    module.T5Generator = SpyT5Generator
    module.checkpoint_provenance = fake_provenance
    monkeypatch.setitem(sys.modules, "vuln2action.generation.t5", module)
    return state


def _make_checkpoint(tmp_path: Path) -> Path:
    checkpoint = tmp_path / "checkpoint"
    checkpoint.mkdir()
    (checkpoint / "model.safetensors").write_bytes(b"weights")
    return checkpoint


# --- GUI-04: explicit T5 configuration only ---------------------------------


def test_default_mode_never_imports_or_constructs_t5(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("V2A_GUI_CHECKPOINT", raising=False)
    checkpoint = _make_checkpoint(tmp_path)
    # Even when the legacy default checkpoint exists on disk, it must be ignored.
    monkeypatch.setattr(gui_app, "DEFAULT_T5_CHECKPOINT", checkpoint)
    state = _spy_t5_module(monkeypatch, fail_on_construct=True)
    imports: list[str] = []
    real_import = builtins.__import__

    def guarded_import(name, *args, **kwargs):
        if name == "vuln2action.generation.t5":
            imports.append(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded_import)

    app = create_app(DATASET)
    client = app.test_client()
    health = client.get("/health").get_json()
    assert health["generator"] == "reference_only"
    assert health["generator_available"] is False

    response = client.get("/api/analyze?cve_id=CVE-2021-44228")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["generation_status"]["status"] == "unavailable"
    assert payload["generation_status"]["provider"] == "unavailable"
    assert "Reference-only mode" in payload["generation_status"]["reason"]
    assert payload["generated_flow"] is None
    assert state["constructed"] == []
    assert imports == []

    html = client.post("/analyze", data={"cve_id": "CVE-2021-44228"}).get_data(as_text=True)
    assert "Reference-only mode" in html
    assert "CAPEC catalog, not generated" in html


def test_explicit_checkpoint_enables_spy_generator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("V2A_GUI_CHECKPOINT", raising=False)
    checkpoint = _make_checkpoint(tmp_path)
    state = _spy_t5_module(monkeypatch)
    app = create_app(DATASET, checkpoint_path=checkpoint)
    client = app.test_client()

    health = client.get("/health").get_json()
    assert health["generator"] == "enabled_explicit"
    assert health["generator_available"] is True
    assert state["constructed"] == [str(checkpoint)]

    payload = client.get("/api/analyze?cve_id=CVE-2024-0001").get_json()
    assert payload["generation_status"]["status"] == "generated"
    assert payload["generation_status"]["provider"] == "t5"
    assert payload["generated_flow"][0]["steps"][0]["description"] == "spy generated survey"
    assert state["provenance_calls"] == [str(checkpoint)]

    html = client.post("/analyze", data={"cve_id": "CVE-2024-0001"}).get_data(as_text=True)
    assert "Generated flow (t5) — observed model output, not validated" in html
    assert "spy generated survey" in html
    assert "Reference execution flow (CAPEC catalog, not generated)" in html


def test_explicit_env_checkpoint_is_honoured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checkpoint = _make_checkpoint(tmp_path)
    monkeypatch.setenv("V2A_GUI_CHECKPOINT", str(checkpoint))
    state = _spy_t5_module(monkeypatch)
    app = create_app(DATASET)
    assert app.config["GENERATOR_MODE"] == "enabled_explicit"
    assert state["constructed"] == [str(checkpoint)]


def test_missing_explicit_checkpoint_does_not_fall_back_to_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("V2A_GUI_CHECKPOINT", raising=False)
    state = _spy_t5_module(monkeypatch, fail_on_construct=True)
    monkeypatch.setattr(gui_app, "DEFAULT_T5_CHECKPOINT", _make_checkpoint(tmp_path))
    app = create_app(DATASET, checkpoint_path=tmp_path / "missing-checkpoint")
    client = app.test_client()

    health = client.get("/health").get_json()
    assert health["generator"] == "unavailable_checkpoint"
    assert health["generator_available"] is False
    assert state["constructed"] == []

    payload = client.get("/api/analyze?cve_id=CVE-2021-44228").get_json()
    reason = payload["generation_status"]["reason"]
    assert "Configured T5 checkpoint is missing or incomplete" in reason
    assert payload["generation_status"]["status"] == "unavailable"
    assert payload["generated_flow"] is None

    html = client.post("/analyze", data={"cve_id": "CVE-2021-44228"}).get_data(as_text=True)
    assert "Configured T5 checkpoint is missing or incomplete" in html
    assert (
        "No generated flow is available. The flow below is a CAPEC reference flow, not T5 output."
        in html
    )


def test_enable_generation_false_disables_even_with_checkpoint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checkpoint = _make_checkpoint(tmp_path)
    monkeypatch.setenv("V2A_GUI_CHECKPOINT", str(checkpoint))
    state = _spy_t5_module(monkeypatch, fail_on_construct=True)
    app = create_app(DATASET, checkpoint_path=checkpoint, enable_generation=False)
    assert app.config["GENERATOR_MODE"] == "disabled"
    assert state["constructed"] == []
    health = app.test_client().get("/health").get_json()
    assert health["generator"] == "disabled"
    assert health["generator_available"] is False


def test_incomplete_explicit_checkpoint_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("V2A_GUI_CHECKPOINT", raising=False)
    checkpoint = tmp_path / "empty-checkpoint"
    checkpoint.mkdir()
    state = _spy_t5_module(monkeypatch, fail_on_construct=True)
    app = create_app(DATASET, checkpoint_path=checkpoint)
    assert app.config["GENERATOR_MODE"] == "unavailable_checkpoint"
    assert state["constructed"] == []
    assert "missing or incomplete" in app.config["GENERATOR_ERROR"]


# --- GUI-01: result sections and labels follow actual backend status --------


def test_no_result_sections_rendered_for_errors(local_client) -> None:
    missing = local_client.post(
        "/analyze",
        data={"cve_id": "CVE-2099-12345", "description": "keep this description"},
    ).get_data(as_text=True)
    assert "NOT_IN_LOCAL_DATASET" in missing
    assert 'role="alert"' in missing
    assert 'value="CVE-2099-12345"' in missing
    assert "keep this description" in missing
    assert 'class="panel result"' not in missing
    assert "Reference execution flow" not in missing
    assert "ExploitDB — direct CVE metadata match" not in missing
    assert "ExploitDB — Word2Vec semantic candidates" not in missing

    invalid = local_client.post(
        "/analyze", data={"cve_id": "abc", "description": "do not lose me"}
    ).get_data(as_text=True)
    assert "INVALID_CVE_ID" in invalid
    assert 'value="abc"' in invalid
    assert "do not lose me" in invalid
    assert 'class="panel result"' not in invalid

    empty = local_client.post("/analyze", data={"cve_id": "", "description": ""})
    assert "INSUFFICIENT_DESCRIPTION" in empty.get_data(as_text=True)
    assert 'class="panel result"' not in empty.get_data(as_text=True)


def test_direct_and_semantic_badges_are_independent(local_client) -> None:
    html = local_client.post(
        "/analyze", data={"cve_id": "CVE-2017-5638", "description": ""}
    ).get_data(as_text=True)
    assert "Label:" not in html
    assert "DIRECT CVE MATCH EVIDENCE (metadata only)" in html
    assert "WORD2VEC SEMANTIC CANDIDATES" not in html
    assert "SEMANTIC MAPPING NOT APPLICABLE" in html
    assert "CAPEC_UNAVAILABLE" in html
    assert (
        "No generated flow is available and no CAPEC reference flow exists because "
        "CAPEC mapping is unavailable." in html
    )
    assert "The flow below is a CAPEC reference flow" not in html


def test_no_match_is_not_rendered_as_direct_match(local_client) -> None:
    html = local_client.post(
        "/analyze", data={"cve_id": "CVE-2022-22965", "description": ""}
    ).get_data(as_text=True)
    payload = local_client.get("/api/analyze?cve_id=CVE-2022-22965").get_json()
    assert payload["exploitdb"]["direct_cve_mapping"]["status"] == "NO_MATCH"
    assert "NO DIRECT CVE MATCH" in html
    assert "NO DIRECT EDB MATCH" in html
    assert "DIRECT CVE MATCH EVIDENCE" not in html
    assert "NO MATCH" in html or "NO_MATCH" in html


def test_metadata_unavailable_is_distinct_from_no_match(tmp_path: Path) -> None:
    app = create_app(
        DATASET,
        exploitdb_metadata_path=tmp_path / "missing-metadata.jsonl",
        enable_generation=False,
    )
    html = (
        app.test_client().post("/analyze", data={"cve_id": "CVE-2021-44228"}).get_data(as_text=True)
    )
    assert "METADATA UNAVAILABLE" in html
    assert "METADATA_UNAVAILABLE" in html
    assert "missing metadata, not a NO_MATCH" in html
    assert "NO DIRECT EDB MATCH" not in html
    assert "DIRECT CVE MATCH EVIDENCE" not in html


def test_semantic_data_error_message_is_specific(tmp_path: Path) -> None:
    broken = tmp_path / "technique_edb_word2vec.jsonl"
    broken.write_text('{"technique": "x", "candidates": []}\n', encoding="utf-8")
    app = create_app(DATASET, exploitdb_semantic_path=broken, enable_generation=False)
    client = app.test_client()
    payload = client.get("/api/analyze?cve_id=CVE-2021-44228").get_json()
    assert payload["exploitdb"]["technique_semantic_mapping"]["status"] == "DATA_ERROR"
    html = client.post("/analyze", data={"cve_id": "CVE-2021-44228"}).get_data(as_text=True)
    assert "SEMANTIC MAPPING DATA ERROR" in html
    assert "failed manifest/hash/format validation" in html
    assert "WORD2VEC SEMANTIC CANDIDATES" not in html


# --- GUI-02 / GUI-03: description-only and record provenance ---------------


def test_description_only_is_marked_unverified_and_not_invalid_cve(local_client) -> None:
    description = "Apache Log4j2 JNDI lookup remote code execution vulnerability"
    page = local_client.post("/analyze", data={"cve_id": "", "description": description}).get_data(
        as_text=True
    )
    assert "USER-PROVIDED DESCRIPTION" in page
    assert "UNVERIFIED DESCRIPTION" in page
    assert "DESCRIPTION_ONLY" in page
    assert "user_input" in page
    assert "No CVE ID was supplied; the description is unverified user input." in page
    assert "INVALID_CVE" not in page
    assert "NOT APPLICABLE" in page
    assert "description_similarity_prediction" in page
    assert description in page
    assert "CVE information" not in page

    payload = local_client.get(
        f"/api/analyze?description={description.replace(' ', '+')}"
    ).get_json()
    assert payload["input_mode"] == "description_only"
    assert payload["record_kind"] == "description_only"
    assert payload["resolution"]["status"] == "DESCRIPTION_ONLY"
    assert payload["resolution"]["provider"] == "user_input"
    assert payload["exploitdb"]["direct_cve_mapping"]["status"] == "NOT_APPLICABLE"
    assert payload["capec_selection"]["status"] == "AVAILABLE"
    method = payload["capec_selection"]["ranking_method"]
    assert method in {"flask_tfidf_legacy", "fastapi_tfidf_legacy", "unified_tfidf"}
    assert "Candidates ranked by" in page
    assert method in page
    assert payload["candidates"][0]["capec_id"] in page
    assert "is_direct_relationship" not in page  # raw field names are not dumped


def test_fake_and_benchmark_records_have_distinct_provenance_badges(local_client) -> None:
    fake = local_client.post(
        "/analyze", data={"cve_id": "CVE-2024-0001", "description": ""}
    ).get_data(as_text=True)
    assert "SAMPLE / FAKE DATA — not a real CVE record" in fake
    assert "Do not present it as a real vulnerability" in fake
    assert "local_reproduction_dataset" in fake
    assert "LOCAL BENCHMARK RECORD" not in fake
    assert "NVD API RECORD" not in fake

    benchmark = local_client.post(
        "/analyze", data={"cve_id": "CVE-2021-44228", "description": ""}
    ).get_data(as_text=True)
    assert "LOCAL BENCHMARK RECORD — snapshot, not live NVD verification" in benchmark
    assert "SAMPLE / FAKE DATA" not in benchmark
    assert "NVD API RECORD" not in benchmark
    assert "not a probability or confidence" in benchmark
    assert "Localhost only" in benchmark


def test_form_examples_are_real_benchmark_cves_not_fake_samples(local_client) -> None:
    page = local_client.get("/").get_data(as_text=True)
    assert "CVE-2021-44228" in page
    assert "CVE-2017-5638" in page
    assert "CVE-2014-6271" in page
    assert "CVE-2022-22965" in page
    assert "CVE-2024-0001" not in page
    assert 'data-fill-value="CVE-2021-44228"' in page
    assert "Real local benchmark CVE examples" in page
    assert "not live NVD verification" in page


def test_rendered_html_uses_correct_arrows_and_dashes(local_client) -> None:
    page = local_client.post(
        "/analyze", data={"cve_id": "CVE-2022-22965", "description": ""}
    ).get_data(as_text=True)
    assert "CVE → CWE → CAPEC → execution flow" in page
    template = TEMPLATE.read_text(encoding="utf-8")
    assert " ? " not in template
    assert "? {{" not in template


# --- GUI-05 / GUI-13: loading, timeout, accessibility, template contract ----


def test_static_loading_timeout_and_accessibility_contract() -> None:
    template = TEMPLATE.read_text(encoding="utf-8")
    css = STYLE.read_text(encoding="utf-8")
    script = SCRIPT.read_text(encoding="utf-8")

    assert 'lang="en"' in template
    assert 'name="viewport"' in template
    assert '<a class="skip-link" href="#main-content">' in template
    assert '<main id="main-content">' in template
    assert 'for="cve_id"' in template
    assert 'for="description"' in template
    assert 'aria-describedby="cve-hint"' in template
    assert 'aria-describedby="desc-hint"' in template
    assert 'id="request-status"' in template
    assert 'role="status" aria-live="polite"' in template
    assert 'role="alert" aria-live="assertive"' in template
    assert 'aria-live="polite" aria-label="Analysis result"' in template
    assert 'data-timeout-ms="120000"' in template
    assert "similarity score" in template
    assert "not a probability or confidence" in template
    assert "script src=" in template and "app.js" in template and "defer" in template

    assert ":focus-visible" in css
    assert "@media (max-width: 700px)" in css
    assert ".result-head" in css and "flex-wrap: wrap" in css
    assert "overflow-wrap: anywhere" in css
    assert ".exploit-code pre" in css and "overflow-x: auto" in css
    assert "white-space: normal" in css

    assert "AbortController" in script
    assert "FormData" in script
    assert "fetch(" in script
    assert "already running" in script
    assert "timed out after" in script
    assert "aria-busy" in script


# --- GUI-06 / docs: raw PoC policy and runtime-accurate documentation -----


def test_raw_poc_snippet_is_not_rendered_in_template() -> None:
    template = TEMPLATE.read_text(encoding="utf-8")
    assert "code.snippet" not in template
    assert "exploit_code.snippet" not in template
    assert "<pre>" not in template
    assert "raw snippet withheld by GUI policy" in template
    assert "raw PoC snippets are never displayed" in template
    assert "Raw PoC source code is not rendered in this web UI." in template


def test_gui_doc_matches_current_checkout_runtime() -> None:
    doc = GUI_DOC.read_text(encoding="utf-8")
    assert "External/unbundled" in doc
    assert "không đi kèm" in doc
    assert "3 CVE giả" in doc
    assert "9 CVE thật" in doc
    assert "reference/demo mode" in doc
    assert "Không render raw PoC source code" in doc
    assert "69.791" not in doc
    assert "predictions=0" in doc
    assert "Chưa kiểm chứng bằng trình duyệt thật" in doc
    assert "feature/paper-reproduction" in doc  # only in the historical note
    assert "báo cáo cũ" in doc


# --- CAPEC C.4.1 shared service contract presentation ----------------------


def test_capec_selection_contract_fields_render_without_override(local_client) -> None:
    payload = local_client.get("/api/analyze?cve_id=CVE-2021-44228").get_json()
    selection = payload["capec_selection"]
    assert selection["status"] == "AVAILABLE"
    assert selection["ranking_method"] == payload["method"]
    assert payload["capec_mapping"]["candidate_ranking_method"] == payload["method"]
    assert payload["capec_mapping"]["shared_selection"] == selection
    row = selection["results"][0]
    expected_fields = {
        "capec_id",
        "name",
        "description",
        "status",
        "rank",
        "score",
        "ranking_method",
        "is_direct_relationship",
        "relationship_source",
        "related_cwe_ids",
        "explanation",
    }
    assert expected_fields <= set(row)

    page = local_client.post(
        "/analyze", data={"cve_id": "CVE-2021-44228", "description": ""}
    ).get_data(as_text=True)
    assert f"<strong>Selection status:</strong> {selection['status']}" in page
    assert selection["ranking_method"] in page
    assert f"candidate count: {selection['candidate_count']}" in page
    assert "Relationship source provenance" in page
    assert "source_sha256" in page
    assert "Limitations" in page
    assert "similarity scores are ranking scores, not probabilities" in page.lower()
    candidate = payload["candidates"][0]
    assert candidate["capec_id"] in page
    assert candidate["name"] in page
    assert candidate["explanation"] in page
    assert "Ranking method:" in page and "not a probability" in page
    # Candidate lifecycle status and relationship classification use backend fields.
    assert candidate["description"] in page
    assert "direct Related_Weakness evidence" in page
    assert "relationship source:" in page


def test_source_unavailable_capec_status_is_not_success(tmp_path: Path) -> None:
    app = create_app(
        DATASET,
        capec_xml_path=tmp_path / "missing-capec.xml",
        enable_generation=False,
    )
    client = app.test_client()
    payload = client.get("/api/analyze?cve_id=CVE-2021-44228").get_json()
    assert payload["capec_selection"]["status"] == "SOURCE_UNAVAILABLE"
    page = client.post("/analyze", data={"cve_id": "CVE-2021-44228"}).get_data(as_text=True)
    assert "CAPEC SOURCE_UNAVAILABLE" in page
    assert "this is not a successful CAPEC mapping" in page
    assert "Candidates ranked by" not in page
    assert "Reference execution flow" not in page
