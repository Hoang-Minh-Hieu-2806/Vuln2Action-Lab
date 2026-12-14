from scripts.prepare_t5_human_eval_pilot import capec_descriptions


def test_capec_descriptions_extracts_catalog_text(tmp_path):
    source = tmp_path / "capec.xml"
    source.write_text(
        '<Attack_Pattern_Catalog><Attack_Pattern ID="66">'
        "<Description> SQL injection\npattern. </Description>"
        "</Attack_Pattern></Attack_Pattern_Catalog>",
        encoding="utf-8",
    )

    assert capec_descriptions(source) == {"CAPEC-66": "SQL injection pattern."}
