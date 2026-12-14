from scripts.analyze_t5_collapse import normalise, prediction_statistics, target_statistics


def test_normalise_collapses_case_and_whitespace():
    assert normalise(" Explore:\n  Scan  ") == "explore: scan"


def test_target_statistics_reports_duplicates_and_capec_diversity():
    rows = [
        {"target": "Explore: Scan", "capec_id": "CAPEC-1"},
        {"target": "explore:   scan", "capec_id": "CAPEC-1"},
        {"target": "Explore: Probe", "capec_id": "CAPEC-2"},
    ]

    stats, top = target_statistics(rows)

    assert stats["total_samples"] == 3
    assert stats["unique_targets_exact"] == 3
    assert stats["unique_targets_normalized"] == 2
    assert stats["duplicate_row_ratio"] == 1 / 3
    assert stats["capec_label_count"] == 2
    assert top[0]["count"] == 2


def test_prediction_statistics_counts_collapse_and_phase_structure():
    rows = [
        {
            "cve_id": "CVE-1",
            "prediction": "Explore: scan Experiment: probe Exploit: validate",
            "reference": "reference A",
        },
        {
            "cve_id": "CVE-2",
            "prediction": "Explore: scan Experiment: probe Exploit: validate",
            "reference": "reference B",
        },
    ]

    stats, top, per_capec = prediction_statistics(
        rows,
        {"CVE-1": "test", "CVE-2": "train"},
        {"CVE-1": "CAPEC-1", "CVE-2": "CAPEC-1"},
    )

    assert stats["unique_predictions_normalized"] == 1
    assert stats["duplicate_prediction_ratio"] == 0.5
    assert stats["all_three_phases_count"] == 2
    assert stats["split_membership_counts"] == {"test": 1, "train": 1}
    assert stats["prediction_to_reference_target_support_ratio"] == 0.5
    assert top[0]["count"] == 2
    assert per_capec == [
        {"capec_id": "CAPEC-1", "rows": 2, "unique_predictions": 1, "top_prediction_ratio": 1.0}
    ]
