"""Prepare a blind, provenance-labelled reviewer sample from T8 fixed-test output."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path
from statistics import median
from typing import Any
from xml.etree import ElementTree

_ROOT = Path(__file__).resolve().parents[1]
for _path in (_ROOT, _ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from evaluation.generation.metrics import bleu
from scripts.analyze_t5_collapse import normalise, read_jsonl, sha256_lf_normalized
from scripts.build_t5_dataset import parse_capec_flows


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def capec_descriptions(path: Path) -> dict[str, str]:
    root = ElementTree.fromstring(path.read_bytes())
    descriptions = {}
    for element in root.iter():
        if not isinstance(element.tag, str) or element.tag.split("}")[-1] != "Attack_Pattern":
            continue
        capec_id = element.get("ID")
        if not capec_id:
            continue
        description = element.findtext("Description") or ""
        descriptions[f"CAPEC-{capec_id}"] = " ".join(description.split())
    return descriptions


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--predictions",
        type=Path,
        default=Path(
            "data/external/t8_full_eval_output/t5_group_split_test_eval/predictions.jsonl"
        ),
    )
    parser.add_argument(
        "--test-rows",
        type=Path,
        default=Path(
            "data/external/t8_full_eval_output/group_split_test_eval_data/flow_validation.jsonl"
        ),
    )
    parser.add_argument(
        "--assignments",
        type=Path,
        default=Path("data/external/t8_group_split/split_assignments.jsonl"),
    )
    parser.add_argument(
        "--eval-manifest",
        type=Path,
        default=Path(
            "data/external/t8_full_eval_output/t5_group_split_test_eval/eval_manifest.json"
        ),
    )
    parser.add_argument("--capec-xml", type=Path, default=Path("data/raw/capec/capec_latest.xml"))
    parser.add_argument("--output-dir", type=Path, default=Path("reports/human-evaluation"))
    args = parser.parse_args()
    output_names = (
        "pilot-dataset.csv",
        "pilot-reference-key.csv",
        "selection-manifest.json",
    )
    collisions = [
        args.output_dir / name for name in output_names if (args.output_dir / name).exists()
    ]
    if collisions:
        parser.error(f"refusing to overwrite existing pilot artifacts: {collisions}")

    manifest = json.loads(args.eval_manifest.read_text(encoding="utf-8-sig"))
    expected_prediction_sha = manifest["files"]["predictions.jsonl"]["sha256"]
    actual_prediction_sha = sha256_lf_normalized(args.predictions)
    if actual_prediction_sha != expected_prediction_sha:
        raise ValueError("prediction JSONL content does not match its frozen manifest hash")

    split_by_cve = {row["cve_id"]: row["split"] for row in read_jsonl(args.assignments)}
    test_rows = {row["cve_id"]: row for row in read_jsonl(args.test_rows)}
    predictions = {row["cve_id"]: row for row in read_jsonl(args.predictions)}
    expected_test = {cve_id for cve_id, split in split_by_cve.items() if split == "test"}
    if set(test_rows) != expected_test or set(predictions) != expected_test:
        raise ValueError("test inputs, frozen split assignment, and predictions differ")
    if len(predictions) != sum(1 for _ in read_jsonl(args.predictions)):
        raise ValueError("prediction artifact contains duplicate CVE IDs")

    capecs = {item["capec_id"]: item for item in parse_capec_flows(args.capec_xml)}
    descriptions = capec_descriptions(args.capec_xml)
    grouped: dict[str, list[tuple[float, str]]] = defaultdict(list)
    for cve_id, row in predictions.items():
        reference_row = test_rows[cve_id]
        if normalise(row["reference"]) != normalise(reference_row["target"]):
            raise ValueError(f"prediction reference differs from split row for {cve_id}")
        capec_id = reference_row["capec_id"]
        score = bleu(row["prediction"], row["reference"], effective_order=True)["bleu"]
        grouped[capec_id].append((score, cve_id))

    selected: dict[str, str] = {}
    selection_details: dict[str, dict[str, Any]] = {}
    for capec_id, members in sorted(grouped.items()):
        scores = [score for score, _cve in members]
        middle = median(scores)
        score, cve_id = min(members, key=lambda item: (abs(item[0] - middle), item[1]))
        selected[cve_id] = f"median-sentence-BLEU-within-{capec_id}"
        selection_details[cve_id] = {"capec_id": capec_id, "sentence_bleu": score}

    remaining = [
        (bleu(row["prediction"], row["reference"], effective_order=True)["bleu"], cve_id)
        for cve_id, row in predictions.items()
        if cve_id not in selected
    ]
    if len(grouped) < 1 or len(remaining) < 3:
        raise ValueError("not enough distinct test cases for a 20-case pilot")
    remaining.sort(key=lambda item: (item[0], item[1]))
    available = [item for item in remaining if item[1] not in selected]
    if len(available) < 3:
        raise ValueError("CAPEC medians leave fewer than three extra cases")
    median_score = median(score for score, _cve in available)
    low = available[0]
    middle = min(
        (item for item in available if item[1] != low[1]),
        key=lambda item: (abs(item[0] - median_score), item[1]),
    )
    high = next(item for item in reversed(available) if item[1] not in {low[1], middle[1]})
    extras = [
        (low, "lowest-sentence-BLEU"),
        (middle, "median-sentence-BLEU"),
        (high, "highest-sentence-BLEU"),
    ]
    for (score, cve_id), stratum in extras:
        selected[cve_id] = stratum
        selection_details[cve_id] = {
            "capec_id": test_rows[cve_id]["capec_id"],
            "sentence_bleu": score,
        }
    if len(selected) != 20:
        raise ValueError(f"expected 20 unique cases, selected {len(selected)}")

    output_sha = actual_prediction_sha
    checkpoint_id = manifest.get("checkpoint", "unrecorded")
    decoding = (
        "T5 group-split Stage 1; include_capec=false; max_input_length=512; "
        "max_target_length=512; num_beams=4; early_stopping=true; fp16=false; "
        "evaluation generate(max_length=512)"
    )
    main_fields = [
        "case_id",
        "cve_id",
        "cve_description",
        "cwe_context_from_capec",
        "capec_id",
        "capec_name",
        "capec_description",
        "generated_flow",
        "provider",
        "checkpoint_id",
        "checkpoint_sha256",
        "checkpoint_hash_status",
        "decoding_configuration",
        "prediction_artifact_sha256",
        "selection_stratum",
    ]
    ref_fields = ["case_id", "cve_id", "capec_id", "reference_flow", "reference_source"]
    main_records = []
    reference_records = []
    for case_id, cve_id in enumerate(sorted(selected), start=1):
        test_row = test_rows[cve_id]
        capec_id = test_row["capec_id"]
        capec = capecs.get(capec_id)
        main_records.append(
            {
                "case_id": f"P{case_id:02d}",
                "cve_id": cve_id,
                "cve_description": test_row["input"],
                "cwe_context_from_capec": "; ".join(capec["cwe_ids"]) if capec else "UNAVAILABLE",
                "capec_id": capec_id,
                "capec_name": test_row["capec_name"],
                "capec_description": descriptions.get(capec_id, "UNAVAILABLE"),
                "generated_flow": predictions[cve_id]["prediction"],
                "provider": "t5",
                "checkpoint_id": checkpoint_id,
                "checkpoint_sha256": "UNAVAILABLE: checkpoint weights are not in this checkout",
                "checkpoint_hash_status": "UNAVAILABLE",
                "decoding_configuration": decoding,
                "prediction_artifact_sha256": output_sha,
                "selection_stratum": selected[cve_id],
            }
        )
        reference_records.append(
            {
                "case_id": f"P{case_id:02d}",
                "cve_id": cve_id,
                "capec_id": capec_id,
                "reference_flow": test_row["target"],
                "reference_source": "MITRE CAPEC-derived fixed-test target; withheld until first-pass review",
            }
        )

    args.output_dir.mkdir(parents=True, exist_ok=True)
    main_path = args.output_dir / "pilot-dataset.csv"
    reference_path = args.output_dir / "pilot-reference-key.csv"
    with main_path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=main_fields)
        writer.writeheader()
        writer.writerows(main_records)
    with reference_path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=ref_fields)
        writer.writeheader()
        writer.writerows(reference_records)

    selection_manifest = {
        "status": "READY_FOR_REVIEW",
        "case_count": 20,
        "source_split": "T8 group-disjoint fixed test (8,303 CVEs); selection did not change model or split",
        "selection": "one per CAPEC selected at within-CAPEC median sentence BLEU; three additional low/median/high sentence-BLEU cases; deterministic CVE ID tie-break",
        "scoring_metric_for_sampling_only": "project sentence BLEU with effective_order=true; not shown in reviewer packet",
        "checkpoint_id": checkpoint_id,
        "checkpoint_weights_sha256": None,
        "prediction_artifact_sha256_lf_normalized": output_sha,
        "prediction_artifact_sha256_raw_local": sha256(args.predictions),
        "eval_manifest": str(args.eval_manifest),
        "split_assignments_sha256": sha256(args.assignments),
        "test_rows_sha256": sha256(args.test_rows),
        "capec_xml_sha256": sha256(args.capec_xml),
        "scoring_values_internal_for_sampling_audit_only": selection_details,
        "reviewer_scores": "NOT COLLECTED",
        "consensus": "NOT AVAILABLE",
    }
    (args.output_dir / "selection-manifest.json").write_text(
        json.dumps(selection_manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {
                k: v
                for k, v in selection_manifest.items()
                if k != "scoring_values_internal_for_sampling_audit_only"
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
