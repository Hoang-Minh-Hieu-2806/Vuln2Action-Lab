from __future__ import annotations

import hashlib
import json

import pytest

from scripts import build_group_split


def _write_rows(path, rows) -> None:
    path.write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows),
        encoding="utf-8",
    )


def _run(dataset, output, **overrides):
    args = {
        "--dataset": str(dataset),
        "--target-field": "target",
        "--output-dir": str(output),
        "--seed": "42",
        "--threshold": "0.85",
        "--validation-ratio": "0.1",
        "--test-ratio": "0.1",
    }
    args.update(overrides)
    argv = [item for pair in args.items() for item in pair]
    return build_group_split.main(argv)


def test_group_split_is_group_and_cve_disjoint(tmp_path):
    shared = "alpha beta gamma delta epsilon zeta eta theta"
    near = f"one {shared}"
    near_other = f"two {shared}"
    rows = [
        {"cve_id": "CVE-0001", "target": shared},
        {"cve_id": "CVE-0002", "target": shared},
        {"cve_id": "CVE-0003", "target": near},
        {"cve_id": "CVE-0004", "target": near_other},
        {"cve_id": "CVE-0005", "target": "kappa lambda mu nu xi omicron pi rho"},
        {"cve_id": "CVE-0005", "target": "sigma tau upsilon phi chi psi omega"},
        {"cve_id": "CVE-0006", "target": "AAAA BBBB CCCC DDDD EEEE FFFF GGGG"},
    ]
    dataset = tmp_path / "flows.jsonl"
    _write_rows(dataset, rows)
    output = tmp_path / "split"

    assert _run(dataset, output) == 0

    manifest = json.loads((output / "split_manifest.json").read_text(encoding="utf-8"))
    leakage = json.loads((output / "leakage_report.json").read_text(encoding="utf-8"))
    assert manifest["source_sha256"] == hashlib.sha256(dataset.read_bytes()).hexdigest()
    assert leakage["status"] == "GROUP_DISJOINT"
    assert leakage["exact_duplicate_groups"] >= 1
    assert leakage["near_duplicate_pairs_merged"] >= 1
    assert leakage["cve_multi_target_groups"] >= 1
    assert leakage["cve_split_overlap"] == 0
    assert leakage["shared_groups_train_validation"] == 0
    assert leakage["shared_groups_train_test"] == 0
    assert leakage["shared_groups_validation_test"] == 0

    assignments = [
        json.loads(line)
        for line in (output / "split_assignments.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(assignments) == len(rows)
    by_cve: dict[str, set[str]] = {}
    by_group: dict[int, set[str]] = {}
    by_target: dict[str, set[str]] = {}
    for row in assignments:
        by_cve.setdefault(row["cve_id"], set()).add(row["split"])
        by_group.setdefault(row["group_id"], set()).add(row["split"])
        by_target.setdefault(row["target"], set()).add(row["split"])
    assert all(len(splits) == 1 for splits in by_cve.values())
    assert all(len(splits) == 1 for splits in by_group.values())
    assert all(len(splits) == 1 for splits in by_target.values())


def test_group_split_requires_three_rows(tmp_path):
    dataset = tmp_path / "flows.jsonl"
    _write_rows(
        dataset,
        [
            {"cve_id": "CVE-0001", "target": "alpha beta gamma"},
            {"cve_id": "CVE-0002", "target": "delta epsilon zeta"},
        ],
    )
    with pytest.raises(SystemExit):
        _run(dataset, tmp_path / "split")


def test_group_split_rejects_invalid_threshold(tmp_path):
    dataset = tmp_path / "flows.jsonl"
    _write_rows(
        dataset,
        [
            {"cve_id": "CVE-0001", "target": "alpha beta gamma"},
            {"cve_id": "CVE-0002", "target": "delta epsilon zeta"},
            {"cve_id": "CVE-0003", "target": "eta theta iota"},
        ],
    )
    with pytest.raises(SystemExit):
        _run(dataset, tmp_path / "split", **{"--threshold": "1.5"})
