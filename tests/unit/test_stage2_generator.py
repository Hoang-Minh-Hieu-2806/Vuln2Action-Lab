"""Stage-2 technique suggestions stay labelled candidates and parse losslessly."""

from vuln2action.connectors import get_sample_cve
from vuln2action.generation.stage2 import Stage2TechniqueGenerator, parse_technique_phases


class _Tokenizer:
    pad_token_id = 0

    def __call__(self, text, **kwargs):
        return {"input_ids": [1, 2, 3], "attention_mask": [1, 1, 1]}

    def decode(self, tokens, skip_special_tokens=True):
        return (
            "Explore: Apache path traversal probe; HTTP version fingerprint "
            "Experiment: directory traversal payload variation "
            "Exploit: CVE-2021-41773 public PoC reference"
        )


class _Model:
    def generate(self, **kwargs):
        return [[5, 6, 7]]


def test_parse_technique_phases_splits_entries_and_keeps_unphased_text():
    phases = parse_technique_phases(
        "preamble note Explore: alpha; beta Experiment: gamma Exploit: delta; epsilon"
    )
    assert phases["Unphased"] == ["preamble note"]
    assert phases["Explore"] == ["alpha", "beta"]
    assert phases["Experiment"] == ["gamma"]
    assert phases["Exploit"] == ["delta", "epsilon"]


def test_parse_technique_phases_tolerates_missing_phases_and_case():
    phases = parse_technique_phases("explore: only this")
    assert phases["Explore"] == ["only this"]
    assert phases["Experiment"] == []
    assert phases["Exploit"] == []


def test_suggest_returns_labelled_candidate_output():
    generator = Stage2TechniqueGenerator(
        checkpoint="fake-checkpoint", model=_Model(), tokenizer=_Tokenizer()
    )
    result = generator.suggest(get_sample_cve("CVE-2024-0002"))
    assert result["status"] == "STAGE2_MODEL_OUTPUT"
    assert result["verified_mapping"] is False
    assert result["cve_id"] == "CVE-2024-0002"
    assert result["phases"]["Explore"] == [
        "Apache path traversal probe",
        "HTTP version fingerprint",
    ]
    assert result["phases"]["Experiment"] == ["directory traversal payload variation"]
    assert result["phases"]["Exploit"] == ["CVE-2021-41773 public PoC reference"]
    assert result["raw_text"].startswith("Explore:")
    assert result["input_protocol"] == "CVE description only (Stage 2 training input)"
