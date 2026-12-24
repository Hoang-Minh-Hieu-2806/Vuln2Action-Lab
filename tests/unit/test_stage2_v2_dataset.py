"""Smoke test for the Stage-2 v2 aligned dataset builder."""

from __future__ import annotations

import json
from pathlib import Path

from scripts import build_stage2_v2_dataset


def _flow_row(index: int, technique: str, description: str) -> dict:
    return {
        "cve_id": f"CVE-2024-{index:04d}",
        "capec_id": f"CAPEC-{index}",
        "capec_name": f"Pattern {index}",
        "split": "train",
        "input": f"Description for CVE-2024-{index:04d}",
        "target": f"Explore: {description}",
        "target_steps": f"Explore: {description}",
        "target_techniques": f"Explore: {technique}",
        "phases": [
            {
                "phase": "Explore",
                "steps": [
                    {
                        "step": 1,
                        "description": description,
                        "techniques": [technique],
                    }
                ],
            },
            {"phase": "Experiment", "steps": []},
            {"phase": "Exploit", "steps": []},
        ],
        "step_count": 1,
        "technique_count": 1,
        "target_exploit": "",
        "target_exploit_techniques": "",
        "exploits": [],
    }


def test_build_stage2_v2_dataset_writes_aligned_target_and_seed_split(tmp_path: Path):
    source = tmp_path / "source"
    source.mkdir()
    words = [
        "zircon quartz topaz opal garnet pearl amber jade",
        "falcon osprey eagle hawk vulture condor kite raven",
        "violin cello flute oboe clarinet bassoon harp organ",
        "basalt granite marble slate gneiss schist shale chalk",
        "mercury venus earth mars jupiter saturn uranus neptune",
        "copper silver gold platinum iron nickel zinc cobalt",
        "piano guitar drum sitar banjo mandolin cello viola",
        "tiger leopard cheetah panther cougar lynx ocelot jaguar",
    ]
    rows = [
        _flow_row(i, f"technique{i}", f"{words[i - 1]} token{i}")
        for i in range(1, 9)
    ]
    (source / "flow_train.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in rows[:6]), encoding="utf-8"
    )
    (source / "flow_validation.jsonl").write_text(
        json.dumps(rows[6]) + "\n", encoding="utf-8"
    )
    (source / "flow_test.jsonl").write_text(
        json.dumps(rows[7]) + "\n", encoding="utf-8"
    )
    exploitdb = tmp_path / "metadata.jsonl"
    exploitdb.write_text(
        "".join(
            json.dumps({"edb_id": str(i), "title": f"technique{i} exploit"}) + "\n"
            for i in range(1, 9)
        ),
        encoding="utf-8",
    )
    out = tmp_path / "out"
    report = tmp_path / "report.json"

    assert build_stage2_v2_dataset.main(
        [
            "--source-dir",
            str(source),
            "--exploitdb",
            str(exploitdb),
            "--mapper",
            "tfidf",
            "--output-dir",
            str(out),
            "--report-out",
            str(report),
            "--kaggle-id",
            "test/stage2-v2-split",
        ]
    ) == 0

    manifest = json.loads((out / "split_manifest.json").read_text(encoding="utf-8"))
    leakage = json.loads((out / "leakage_report.json").read_text(encoding="utf-8"))
    assert leakage["status"] == "GROUP_DISJOINT"
    assert manifest["seed"] == 46
    assert sum(len(values) for values in manifest["splits"].values()) == 8
    first = json.loads((out / "flow_train.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert first["split"] == "train"
    assert "Exploits:" in first["target_exploit_flow"]
    assert "technique" in first["target_exploit_flow"]
    assert (out / "dataset-metadata.json").is_file()
    assert json.loads(report.read_text(encoding="utf-8"))["target_field"] == "target_exploit_flow"