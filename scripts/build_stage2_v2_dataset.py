"""Build the paper-aligned Stage-2 dataset and a fresh seed-46 group split.

Steps:
1. Read all source flow rows (CAPEC phases + CVE input).
2. Extract ordered techniques and map each technique to an ExploitDB description
   with the chosen description-only mapper (Word2Vec or TF-IDF).
3. Build ``target_exploit_flow`` by replacing every technique with its mapped
   description while preserving step/phase order.
4. Build a new group-disjoint split (seed 46 by default; seeds 42-45 are closed)
   and write Kaggle-ready split files under --output-dir.

No exploit source code is downloaded or executed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import statistics
import sys
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[1]
for _entry in (_ROOT, _ROOT / "src"):
    if str(_entry) not in sys.path:
        sys.path.insert(0, str(_entry))

from scripts import build_group_split
from vuln2action.domain import ExploitRecord
from vuln2action.generation.flow_dataset import enrich_flow_row, row_techniques
from vuln2action.mapping.exploit import (
    ExploitMatch,
    TfidfExploitMapper,
    Word2VecExploitMapper,
)
from vuln2action.utils.filesystem import resolve_path


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _display(path: Path) -> str:
    try:
        return path.relative_to(_ROOT).as_posix()
    except ValueError:
        return str(path)


def _load_exploits(path: Path) -> list[ExploitRecord]:
    records: list[ExploitRecord] = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            row = json.loads(line)
            if "exploit_id" in row:
                record = ExploitRecord.model_validate(row)
            else:
                edb_id = str(row.get("edb_id") or row.get("id") or "").strip()
                description = str(row.get("description") or row.get("title") or "").strip()
                if not edb_id or not description:
                    continue
                record = ExploitRecord(
                    exploit_id=f"EDB-{edb_id}",
                    description=description,
                    file_path=str(row.get("file_path") or row.get("file") or ""),
                    type=str(row.get("type") or ""),
                    platform=str(row.get("platform") or ""),
                    date_published=str(row.get("date_published") or ""),
                    verified=bool(row.get("verified") or False),
                )
            if record.description.strip():
                records.append(record)
    if not records:
        raise ValueError(f"no usable ExploitDB descriptions in {path}")
    return records


def _word_stats(texts: list[str]) -> dict[str, float | int]:
    lengths = sorted(len(text.split()) for text in texts)
    if not lengths:
        return {"count": 0, "mean": 0.0, "p50": 0, "p90": 0, "max": 0}
    return {
        "count": len(lengths),
        "mean": round(statistics.mean(lengths), 1),
        "p50": lengths[len(lengths) // 2],
        "p90": lengths[int(len(lengths) * 0.9)],
        "max": lengths[-1],
    }


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir", default="data/external/stage2_split_kaggle")
    parser.add_argument("--exploitdb", default="data/external/exploitdb/metadata.jsonl")
    parser.add_argument("--mapper", choices=["word2vec", "tfidf"], default="word2vec")
    parser.add_argument("--output-dir", default="data/external/stage2_v2_seed46_kaggle")
    parser.add_argument(
        "--report-out",
        default="reports/execution/stage2-v2-dataset-report.json",
    )
    parser.add_argument("--kaggle-id", default="ttalgies/v2a-stage2-v2-seed46-split")
    parser.add_argument("--kaggle-title", default="V2A Stage2 V2 Seed46 Split")
    parser.add_argument("--seed", type=int, default=46)
    parser.add_argument("--threshold", type=float, default=0.85)
    parser.add_argument("--validation-ratio", type=float, default=0.1)
    parser.add_argument("--test-ratio", type=float, default=0.1)
    parser.add_argument("--epochs", type=int, default=10)
    args = parser.parse_args(argv)

    source_dir = resolve_path(args.source_dir)
    source_paths = [
        source_dir / "flow_train.jsonl",
        source_dir / "flow_validation.jsonl",
        source_dir / "flow_test.jsonl",
    ]
    missing = [str(path) for path in source_paths if not path.is_file()]
    if missing:
        parser.error(f"missing source files: {missing}")
    rows: list[dict[str, Any]] = []
    for path in source_paths:
        with path.open(encoding="utf-8") as handle:
            rows.extend(json.loads(line) for line in handle if line.strip())
    if len({row["cve_id"] for row in rows}) != len(rows):
        parser.error("source rows must have unique cve_id values")

    exploit_path = resolve_path(args.exploitdb)
    exploits = _load_exploits(exploit_path)
    techniques: list[str] = []
    seen: set[str] = set()
    for row in rows:
        for technique in row_techniques(row):
            if technique not in seen:
                seen.add(technique)
                techniques.append(technique)
    if args.mapper == "word2vec":
        mapper = Word2VecExploitMapper(
            exploits,
            background_texts=techniques,
            epochs=args.epochs,
            seed=42,
        )
    else:
        mapper = TfidfExploitMapper(exploits, background_texts=techniques)
    mapping: dict[str, ExploitMatch] = mapper.map_many(techniques)

    enriched: list[dict[str, Any]] = []
    for row in rows:
        enriched_row = enrich_flow_row(row, mapping)
        enriched_row.pop("split", None)
        enriched.append(enriched_row)

    out = resolve_path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    full_path = out / "flow_dataset.jsonl"
    with full_path.open("w", encoding="utf-8", newline="\n") as handle:
        for row in enriched:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")

    split_argv = [
        "--dataset",
        str(full_path),
        "--target-field",
        "target_exploit_flow",
        "--output-dir",
        str(out),
        "--seed",
        str(args.seed),
        "--threshold",
        str(args.threshold),
        "--validation-ratio",
        str(args.validation_ratio),
        "--test-ratio",
        str(args.test_ratio),
    ]
    build_group_split.main(split_argv)
    manifest = json.loads((out / "split_manifest.json").read_text(encoding="utf-8"))
    leakage = json.loads((out / "leakage_report.json").read_text(encoding="utf-8"))
    if leakage.get("status") != "GROUP_DISJOINT":
        parser.error(f"split is not GROUP_DISJOINT: {leakage}")
    split_sets = {name: set(cves) for name, cves in manifest["splits"].items()}
    split_of: dict[str, str] = {}
    for name, cves in split_sets.items():
        for cve_id in cves:
            split_of[cve_id] = name
    if len(split_of) != len(enriched):
        parser.error("split assignment count does not match dataset rows")
    grouped_rows: dict[str, list[dict[str, Any]]] = {
        "train": [],
        "validation": [],
        "test": [],
    }
    for row in enriched:
        split = split_of[row["cve_id"]]
        row["split"] = split
        grouped_rows[split].append(row)
    for name, split_rows in grouped_rows.items():
        path = out / f"flow_{name}.jsonl"
        with path.open("w", encoding="utf-8", newline="\n") as handle:
            for row in split_rows:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")

    score_values = [match.score for match in mapping.values()]
    target_texts = [row["target_exploit_flow"] for row in enriched]
    unique_targets = len(set(target_texts))
    stats = {
        "source": {
            "source_dir": _display(source_dir),
            "flow_sha256": {path.name: _sha256(path) for path in source_paths},
            "exploitdb": _display(exploit_path),
            "exploitdb_sha256": _sha256(exploit_path),
            "exploitdb_descriptions": len(exploits),
        },
        "mapper": args.mapper,
        "mapping": {
            "techniques": len(techniques),
            "mapped_techniques": len(mapping),
            "score_mean": round(statistics.mean(score_values), 4) if score_values else None,
            "score_median": round(statistics.median(score_values), 4) if score_values else None,
        },
        "rows": len(enriched),
        "train": len(grouped_rows["train"]),
        "validation": len(grouped_rows["validation"]),
        "test": len(grouped_rows["test"]),
        "unique_capec": len({row["capec_id"] for row in enriched}),
        "unique_targets": unique_targets,
        "target_field": "target_exploit_flow",
        "target_exploit_flow_words": _word_stats(target_texts),
        "split": {
            "seed": args.seed,
            "threshold": args.threshold,
            "manifest_sha256": _sha256(out / "split_manifest.json"),
            "leakage": leakage,
        },
        "note": (
            "Stage-2 v2 uses ordered technique extraction and replacement by mapped "
            "ExploitDB descriptions. Mapping is semantic/lexical similarity, not a "
            "verified CVE-to-exploit association."
        ),
    }
    (out / "flow_stats.json").write_text(
        json.dumps(stats, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    dataset_metadata = {
        "title": args.kaggle_title,
        "id": args.kaggle_id,
        "licenses": [{"name": "CC0-1.0"}],
    }
    (out / "dataset-metadata.json").write_text(
        json.dumps(dataset_metadata, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    report_path = resolve_path(args.report_out)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(
        json.dumps(stats, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(
        f"rows={stats['rows']} train={stats['train']} validation={stats['validation']} "
        f"test={stats['test']} targets={unique_targets} mapper={args.mapper}"
    )
    print(
        f"manifest_sha256={stats['split']['manifest_sha256']} "
        f"status={leakage['status']} out={out}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
