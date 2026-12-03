import json

from scripts import build_human_eval_candidate


def test_human_eval_candidate_package_has_blank_scores(tmp_path):
    dataset = tmp_path / "flow_validation.jsonl"
    rows = [
        {
            "cve_id": f"CVE-TEST-{index}",
            "input": f"Sample description {index}",
            "target": f"Explore: step {index}",
            "capec_id": "CAPEC-1",
            "capec_name": "Sample",
        }
        for index in range(20)
    ]
    dataset.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    out = tmp_path / "human-eval"

    assert (
        build_human_eval_candidate.main(
            ["--dataset", str(dataset), "--output-dir", str(out), "--cases", "20", "--seed", "42"]
        )
        == 0
    )

    cases = [
        json.loads(line)
        for line in (out / "cases.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    scores = [
        json.loads(line)
        for line in (out / "scores.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(cases) == 20
    assert len(scores) == 20
    assert all(row["workflow"] for row in cases)
    assert all(
        row["scores"] == {"correctness": None, "completeness": None, "clarity": None}
        for row in scores
    )
    assert all(row["reviewed_at"] is None for row in scores)

    packet = (out / "reviewer_packet.md").read_text(encoding="utf-8")
    reference = (out / "reference_material.md").read_text(encoding="utf-8")
    assert "AWAITING REVIEWER" in packet
    assert "Reference material" not in packet
    assert "Reference flow" in reference

    provenance = json.loads((out / "provenance.json").read_text(encoding="utf-8"))
    assert provenance["case_count"] == 20
    assert provenance["scores_filled"] is False
    assert provenance["authoritative_split_available"] is False
