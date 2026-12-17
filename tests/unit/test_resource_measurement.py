"""Tests that resource measurement refuses altered or incomplete pilot data."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from scripts.measure_resources import load_pilot

ROOT = Path(__file__).resolve().parents[2]


def test_resource_input_is_exact_verified_twenty_case_package() -> None:
    rows = load_pilot(ROOT / "reports/human-evaluation/pilot-dataset.csv")
    assert len(rows) == 20
    assert len({row["cve_id"] for row in rows}) == 20


def test_resource_input_hash_is_independent_of_checkout_line_endings(tmp_path) -> None:
    source = ROOT / "reports/human-evaluation/pilot-dataset.csv"
    normalized = source.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    copied = tmp_path / source.name
    copied.write_bytes(normalized.replace(b"\n", b"\r\n"))
    assert len(load_pilot(copied)) == 20


def test_resource_input_rejects_modified_package(tmp_path) -> None:
    source = ROOT / "reports/human-evaluation/pilot-dataset.csv"
    copied = tmp_path / source.name
    shutil.copyfile(source, copied)
    with copied.open("a", encoding="utf-8") as stream:
        stream.write("\n")
    with pytest.raises(ValueError, match="hash"):
        load_pilot(copied)
