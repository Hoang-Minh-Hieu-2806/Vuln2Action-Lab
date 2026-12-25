"""Benchmark CVE-description to ExploitDB retrieval using weak CVE-code labels.

This script is offline. It requires a complete processed reproduction dataset and
a local SBERT model directory; it never downloads or executes ExploitDB code.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import platform
import random
import sys
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer

ROOT = Path(__file__).resolve().parents[1]
for _entry in (ROOT, ROOT / "src"):
    if str(_entry) not in sys.path:
        sys.path.insert(0, str(_entry))

from vuln2action.domain import CveRecord, ExploitRecord
from vuln2action.mapping import SbertExploitMapper, Word2VecExploitMapper
from vuln2action.utils.filesystem import read_jsonl

MIN_LABELED_CVES = 1_000
TOP_K = (1, 5, 10)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_ids(ids: list[str]) -> str:
    payload = json.dumps(ids, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def sha256_tree(path: Path) -> str:
    digest = hashlib.sha256()
    for file_path in sorted(item for item in path.rglob("*") if item.is_file()):
        relative = file_path.relative_to(path).as_posix().encode("utf-8")
        digest.update(len(relative).to_bytes(8, "big"))
        digest.update(relative)
        digest.update(file_path.stat().st_size.to_bytes(8, "big"))
        digest.update(bytes.fromhex(sha256_file(file_path)))
    return digest.hexdigest()


def _package_version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def make_split(
    cve_ids: list[str], dataset_sha256: dict[str, str], seed: int = 42
) -> dict[str, Any]:
    if len(set(cve_ids)) != len(cve_ids) or len(cve_ids) < 2:
        raise ValueError("split requires at least two unique CVE ids")
    ordered = sorted(set(cve_ids))
    rng = random.Random(seed)
    rng.shuffle(ordered)
    dev_count = max(1, round(len(ordered) * 0.2))
    dev_ids, test_ids = sorted(ordered[:dev_count]), sorted(ordered[dev_count:])
    return {
        "protocol": "CVE-level random split, 20% dev / 80% test",
        "seed": seed,
        "dataset_sha256": dataset_sha256,
        "dev_cve_ids": dev_ids,
        "test_cve_ids": test_ids,
        "dev_cve_ids_sha256": sha256_ids(dev_ids),
        "test_cve_ids_sha256": sha256_ids(test_ids),
    }


def load_or_create_split(path: Path, cve_ids: list[str], hashes: dict[str, str]) -> dict[str, Any]:
    if path.exists():
        split = json.loads(path.read_text(encoding="utf-8"))
        if split.get("dataset_sha256") != hashes:
            raise ValueError("Frozen split belongs to different dataset hashes")
    else:
        split = make_split(cve_ids, hashes)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(split, stream, indent=2)
            stream.write("\n")
    dev, test = set(split["dev_cve_ids"]), set(split["test_cve_ids"])
    if (
        len(dev) != len(split["dev_cve_ids"])
        or len(test) != len(split["test_cve_ids"])
        or dev & test
        or dev | test != set(cve_ids)
    ):
        raise ValueError("Frozen dev/test CVE ids are overlapping or incomplete")
    if split.get("dev_cve_ids_sha256") != sha256_ids(split["dev_cve_ids"]) or split.get(
        "test_cve_ids_sha256"
    ) != sha256_ids(split["test_cve_ids"]):
        raise ValueError("Frozen dev/test CVE id hash does not match the manifest")
    return split


def choose_threshold(labels: list[bool], scores: list[float]) -> dict[str, float]:
    if not labels or len(labels) != len(scores):
        raise ValueError("threshold selection requires aligned non-empty dev labels/scores")
    candidates = sorted(set(scores))
    best: tuple[float, float, float, float] | None = None
    for threshold in candidates:
        tp = sum(label and score >= threshold for label, score in zip(labels, scores, strict=True))
        fp = sum(
            not label and score >= threshold for label, score in zip(labels, scores, strict=True)
        )
        fn = sum(label and score < threshold for label, score in zip(labels, scores, strict=True))
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        candidate = (f1, precision, threshold, recall)
        if best is None or candidate[:3] > best[:3]:
            best = candidate
    assert best is not None
    return {
        "threshold": best[2],
        "dev_precision": best[1],
        "dev_recall": best[3],
        "dev_f1": best[0],
    }


def retrieval_metrics(rows: list[dict[str, Any]], relevant: dict[str, set[str]]) -> dict[str, Any]:
    if not rows:
        raise ValueError("no labeled queries available for evaluation")
    recalls = {k: 0.0 for k in TOP_K}
    reciprocal_rank = 0.0
    for row in rows:
        relevant_ids = relevant[row["cve_id"]]
        if not relevant_ids:
            raise ValueError(f"query {row['cve_id']} has no relevant ExploitDB records")
        ranked_ids = row["ranked_ids"]
        rank = next(
            (index for index, exploit_id in enumerate(ranked_ids, 1) if exploit_id in relevant_ids),
            None,
        )
        if rank is not None:
            reciprocal_rank += 1.0 / rank
        for k in TOP_K:
            retrieved = set(ranked_ids[:k])
            recalls[k] += len(retrieved & relevant_ids) / len(relevant_ids)
    return {
        "queries": len(rows),
        "recall_at": {str(k): recalls[k] / len(rows) for k in TOP_K},
        "mrr": reciprocal_rank / len(rows),
    }


def threshold_metrics(
    labels: list[bool], scores: list[float], threshold: float
) -> dict[str, float | int]:
    predicted = [score >= threshold for score in scores]
    tp = sum(y and p for y, p in zip(labels, predicted, strict=True))
    fp = sum(not y and p for y, p in zip(labels, predicted, strict=True))
    fn = sum(y and not p for y, p in zip(labels, predicted, strict=True))
    tn = sum(not y and not p for y, p in zip(labels, predicted, strict=True))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "threshold": threshold,
        "precision": precision,
        "recall": recall,
        "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
        "confusion_matrix_tn_fp_fn_tp": [tn, fp, fn, tp],
    }


def tfidf_ranker(exploits: list[ExploitRecord]):
    descriptions = [record.description for record in exploits]
    vectorizer = TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, stop_words="english")
    matrix = vectorizer.fit_transform(descriptions)

    def rank(queries: dict[str, str], top_k: int) -> dict[str, list[tuple[str, float]]]:
        output = {}
        for cve_id, text in queries.items():
            similarities = (vectorizer.transform([text]) @ matrix.T).toarray()[0]
            indices = np.argsort(-similarities, kind="stable")[:top_k]
            output[cve_id] = [
                (exploits[int(i)].exploit_id, float(similarities[i])) for i in indices
            ]
        return output

    return rank


def _encoder_ranker(
    mapper: Any, queries: dict[str, str], top_k: int
) -> dict[str, list[tuple[str, float]]]:
    ranked = mapper.rank_many(queries.values(), top_k=top_k)
    by_text = {text: matches for text, matches in ranked.items()}
    return {
        cve_id: [(match.exploit_id, match.score) for match in by_text.get(text, [])]
        for cve_id, text in queries.items()
    }


def relevance_index(cve_ids: set[str], exploits: list[ExploitRecord]) -> dict[str, set[str]]:
    relevant: dict[str, set[str]] = {}
    for record in exploits:
        for cve_id in record.cve_ids:
            if cve_id in cve_ids:
                relevant.setdefault(cve_id, set()).add(record.exploit_id)
    return relevant


def run_benchmark(
    dataset_dir: Path,
    output_dir: Path,
    split_path: Path,
    sbert_model_path: Path,
    min_labeled_cves: int = MIN_LABELED_CVES,
) -> dict[str, Any]:
    if output_dir.exists():
        raise FileExistsError(f"refusing to overwrite benchmark output: {output_dir}")
    cve_path, exploit_path = dataset_dir / "cves.jsonl", dataset_dir / "exploitdb.jsonl"
    missing = [str(path) for path in (cve_path, exploit_path) if not path.is_file()]
    if missing:
        raise FileNotFoundError("full local inputs missing: " + ", ".join(missing))
    hashes = {"cves.jsonl": sha256_file(cve_path), "exploitdb.jsonl": sha256_file(exploit_path)}
    cves = [CveRecord.model_validate(row) for row in read_jsonl(cve_path)]
    exploits = [
        ExploitRecord.model_validate(row)
        for row in read_jsonl(exploit_path)
        if row.get("description", "").strip()
    ]
    if len({cve.cve_id for cve in cves}) != len(cves):
        raise ValueError("CVE input contains duplicate CVE ids")
    relevant = relevance_index({cve.cve_id for cve in cves}, exploits)
    query_text = {
        cve.cve_id: cve.description.strip()
        for cve in cves
        if cve.cve_id in relevant and cve.description.strip()
    }
    missing_query_text = len(relevant) - len(query_text)
    relevant = {cve_id: relevant[cve_id] for cve_id in query_text}
    if len(relevant) < min_labeled_cves:
        raise ValueError(
            f"only {len(relevant)} labeled CVEs; require >= {min_labeled_cves}; refusing fixture-scale benchmark"
        )
    if not sbert_model_path.is_dir():
        raise FileNotFoundError(
            f"SBERT model must be present locally (network disabled): {sbert_model_path}"
        )
    model_tree_sha256 = sha256_tree(sbert_model_path)
    split = load_or_create_split(split_path, list(relevant), hashes)
    labeled_dev = {
        cve_id: query_text[cve_id] for cve_id in split["dev_cve_ids"] if cve_id in relevant
    }
    labeled_test = {
        cve_id: query_text[cve_id] for cve_id in split["test_cve_ids"] if cve_id in relevant
    }
    all_queries = {**labeled_dev, **labeled_test}
    max_k = max(TOP_K)
    models: dict[str, Any] = {"tfidf": tfidf_ranker(exploits)}
    models["word2vec"] = lambda queries, top_k: _encoder_ranker(
        Word2VecExploitMapper(exploits), queries, top_k
    )
    from sentence_transformers import SentenceTransformer

    sbert = SbertExploitMapper(
        exploits, model=SentenceTransformer(str(sbert_model_path), device="cpu")
    )
    models["sbert"] = lambda queries, top_k: _encoder_ranker(sbert, queries, top_k)

    results: dict[str, Any] = {}
    saved_predictions: dict[str, Any] = {}
    for name, ranker in models.items():
        ranked = ranker(all_queries, max_k)
        by_id = {
            cve_id: {
                "ranked_ids": [exploit_id for exploit_id, _ in values],
                "top1_score": values[0][1] if values else 0.0,
                "top1_relevant": bool(values and values[0][0] in relevant[cve_id]),
            }
            for cve_id, values in ranked.items()
        }
        dev_rows = [{"cve_id": cve_id, **by_id[cve_id]} for cve_id in labeled_dev]
        test_rows = [{"cve_id": cve_id, **by_id[cve_id]} for cve_id in labeled_test]
        threshold = choose_threshold(
            [row["top1_relevant"] for row in dev_rows], [row["top1_score"] for row in dev_rows]
        )
        results[name] = {
            "dev": {
                "retrieval": retrieval_metrics(dev_rows, relevant),
                "threshold_selected_on_dev": threshold,
            },
            "test": {
                "retrieval": retrieval_metrics(test_rows, relevant),
                "threshold_metrics": threshold_metrics(
                    [row["top1_relevant"] for row in test_rows],
                    [row["top1_score"] for row in test_rows],
                    threshold["threshold"],
                ),
            },
        }
        saved_predictions[name] = {"dev": by_id_for(dev_rows), "test": by_id_for(test_rows)}

    payload = {
        "protocol": "Weak labels from ExploitDB CSV CVE codes; CVE-description queries; 20% dev / 80% fixed test; thresholds selected only on dev.",
        "label_limitations": "Weak labels; a CVE can have multiple ExploitDB records and descriptions may repeat CVE/product names.",
        "counts": {
            "cves": len(cves),
            "exploit_descriptions": len(exploits),
            "labeled_cves": len(relevant),
            "dev_labeled": len(labeled_dev),
            "test_labeled": len(labeled_test),
            "labeled_without_description_excluded": missing_query_text,
        },
        "dataset_sha256": hashes,
        "environment": {
            "python": platform.python_version(),
            "numpy": np.__version__,
            "scikit_learn": _package_version("scikit-learn"),
            "gensim": _package_version("gensim"),
            "sentence_transformers": _package_version("sentence-transformers"),
        },
        "code_sha256": {
            "benchmark_script": sha256_file(Path(__file__).resolve()),
            "exploit_mapper": sha256_file(ROOT / "src/vuln2action/mapping/exploit.py"),
        },
        "model_configuration": {
            "tfidf": {"ngram_range": [1, 2], "sublinear_tf": True, "stop_words": "english"},
            "word2vec": {
                "vector_size": 100,
                "window": 5,
                "epochs": 10,
                "seed": 42,
                "workers": 1,
            },
            "sbert": {
                "model_path": str(sbert_model_path),
                "model_tree_sha256": model_tree_sha256,
                "batch_size": 64,
                "device": "cpu",
            },
        },
        "split_manifest_sha256": sha256_file(split_path),
        "split": split,
        "metrics": results,
        "predictions": saved_predictions,
    }
    output_dir.mkdir(parents=True, exist_ok=False)
    with (output_dir / "benchmark.json").open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(payload, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    return payload


def by_id_for(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {
        row["cve_id"]: {
            "ranked_ids": row["ranked_ids"],
            "top1_score": row["top1_score"],
            "top1_relevant": row["top1_relevant"],
        }
        for row in rows
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset-dir", type=Path, default=ROOT / "data/processed/reproduction")
    parser.add_argument(
        "--split-manifest",
        type=Path,
        default=ROOT / "data/external/sbert_retrieval/split_manifest.json",
    )
    parser.add_argument(
        "--sbert-model-path",
        type=Path,
        required=True,
        help="Existing local SentenceTransformer directory; no model download is performed",
    )
    parser.add_argument(
        "--out", type=Path, required=True, help="New output directory; must not already exist"
    )
    parser.add_argument("--min-labeled-cves", type=int, default=MIN_LABELED_CVES)
    args = parser.parse_args(argv)
    if args.min_labeled_cves < MIN_LABELED_CVES:
        parser.error(f"--min-labeled-cves may not be below {MIN_LABELED_CVES}")
    result = run_benchmark(
        args.dataset_dir,
        args.out,
        args.split_manifest,
        args.sbert_model_path,
        args.min_labeled_cves,
    )
    print(
        json.dumps(
            {
                "counts": result["counts"],
                "metrics": result["metrics"],
                "split_manifest_sha256": result["split_manifest_sha256"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
