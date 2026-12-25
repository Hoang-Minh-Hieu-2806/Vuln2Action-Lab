"""Synthetic unit tests for retrieval metrics; not experimental benchmark results."""

from __future__ import annotations

import json

import pytest

from scripts.benchmark_sbert_retrieval import (
    choose_threshold,
    load_or_create_split,
    make_split,
    relevance_index,
    retrieval_metrics,
    threshold_metrics,
)


def test_synthetic_threshold_uses_labels_and_scores_without_external_test_data() -> None:
    chosen = choose_threshold([True, True, False, False], [0.9, 0.7, 0.6, 0.1])
    assert chosen["threshold"] == 0.7
    assert chosen["dev_f1"] == 1.0
    test_metrics = threshold_metrics([True, False], [0.8, 0.75], chosen["threshold"])
    assert test_metrics["confusion_matrix_tn_fp_fn_tp"] == [0, 1, 0, 1]


def test_synthetic_retrieval_metrics_use_first_relevant_rank() -> None:
    rows = [
        {"cve_id": "CVE-A", "ranked_ids": ["EDB-1", "EDB-2"]},
        {"cve_id": "CVE-B", "ranked_ids": ["EDB-3", "EDB-4"]},
    ]
    metrics = retrieval_metrics(rows, {"CVE-A": {"EDB-2"}, "CVE-B": {"EDB-3"}})
    assert metrics == {"queries": 2, "recall_at": {"1": 0.5, "5": 1.0, "10": 1.0}, "mrr": 0.75}


def test_recall_at_k_counts_all_relevant_exploits_per_cve() -> None:
    metrics = retrieval_metrics(
        [{"cve_id": "CVE-A", "ranked_ids": ["EDB-1", "EDB-2", "EDB-3"]}],
        {"CVE-A": {"EDB-1", "EDB-2"}},
    )
    assert metrics["recall_at"] == {"1": 0.5, "5": 1.0, "10": 1.0}
    assert metrics["mrr"] == 1.0


def test_relevance_index_maps_exploits_to_known_cves_only() -> None:
    from vuln2action.domain import ExploitRecord

    exploits = [
        ExploitRecord(exploit_id="EDB-1", description="a", cve_ids=["CVE-A", "CVE-UNKNOWN"]),
        ExploitRecord(exploit_id="EDB-2", description="b", cve_ids=["CVE-A"]),
        ExploitRecord(exploit_id="EDB-3", description="c", cve_ids=[]),
    ]
    assert relevance_index({"CVE-A", "CVE-B"}, exploits) == {"CVE-A": {"EDB-1", "EDB-2"}}


def test_split_is_seeded_and_frozen_manifest_checks_source_hashes(tmp_path) -> None:
    ids = [f"CVE-2020-{index:04d}" for index in range(100)]
    hashes = {"dataset.jsonl": "a" * 64}
    expected = make_split(ids, hashes)
    path = tmp_path / "split.json"
    first = load_or_create_split(path, ids, hashes)
    second = load_or_create_split(path, ids, hashes)
    assert first == second == expected
    with pytest.raises(ValueError, match="different dataset hashes"):
        load_or_create_split(path, ids, {"dataset.jsonl": "b" * 64})


def test_split_manifest_pins_test_ids_and_rejects_edits(tmp_path) -> None:
    ids = [f"CVE-2020-{index:04d}" for index in range(100)]
    path = tmp_path / "split.json"
    manifest = load_or_create_split(path, ids, {"dataset.jsonl": "a" * 64})
    assert manifest["test_cve_ids_sha256"]
    manifest["test_cve_ids"][0], manifest["test_cve_ids"][1] = (
        manifest["test_cve_ids"][1],
        manifest["test_cve_ids"][0],
    )
    path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="hash"):
        load_or_create_split(path, ids, {"dataset.jsonl": "a" * 64})


def test_split_rejects_duplicate_cve_ids() -> None:
    with pytest.raises(ValueError, match="unique CVE"):
        make_split(["CVE-1", "CVE-1"], {"dataset.jsonl": "a" * 64})


def test_fixture_scale_benchmark_inputs_are_rejected_without_live_data(tmp_path) -> None:
    with pytest.raises(FileNotFoundError, match="full local inputs missing"):
        from scripts.benchmark_sbert_retrieval import run_benchmark

        run_benchmark(
            tmp_path,
            tmp_path / "out",
            tmp_path / "split.json",
            tmp_path / "missing-model",
            min_labeled_cves=1_000,
        )
    assert not (tmp_path / "out").exists()


def test_existing_output_path_is_rejected_before_dataset_access(tmp_path) -> None:
    output = tmp_path / "existing"
    output.mkdir()
    with pytest.raises(FileExistsError, match="refusing to overwrite"):
        from scripts.benchmark_sbert_retrieval import run_benchmark

        run_benchmark(
            tmp_path / "missing-inputs",
            output,
            tmp_path / "split.json",
            tmp_path / "missing-model",
        )
