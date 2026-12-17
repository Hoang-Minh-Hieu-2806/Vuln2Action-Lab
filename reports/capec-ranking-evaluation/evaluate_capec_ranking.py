"""Read-only, deterministic CAPEC ranking policy evaluation.

Run from repository root:
    python reports/capec-ranking-evaluation/evaluate_capec_ranking.py --help
    python reports/capec-ranking-evaluation/evaluate_capec_ranking.py --output-dir reports/capec-ranking-evaluation/results

The default input is the frozen 21-case independent-label benchmark. This tool
never downloads data, trains models, modifies input files, or overwrites output.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
import unicodedata
from collections import defaultdict
from pathlib import Path
from statistics import mean, median
from typing import Any
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[2]
for _path in (ROOT, ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from vuln2action.connectors.mitre import _strip_namespaces, parse_capec_xml
from vuln2action.mapping import TfidfCapecSelector
from vuln2action.retrieval.capec import (
    build_capec_index,
    parse_capec_related_weaknesses,
    rank_candidates,
)
from vuln2action.retrieval.text import STOPWORDS, split_camel_case, tokenize

METHOD_NAMES = ("flask_tfidf", "fastapi_tfidf", "direct_relation", "unified_tfidf")
STATUS_EXCLUDED = {"Deprecated", "Obsolete"}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def normalize_unified(text: str) -> str:
    text = unicodedata.normalize("NFKC", text or "")
    return " ".join(split_camel_case(text).split())


def numeric_capec_key(capec_id: str) -> tuple[int, str]:
    match = re.fullmatch(r"CAPEC-(\d+)", capec_id.upper())
    return (int(match.group(1)), capec_id.upper()) if match else (2**63 - 1, capec_id.upper())


def load_statuses(path: Path) -> dict[str, str]:
    root = _strip_namespaces(ElementTree.parse(path).getroot())
    statuses = {}
    for node in root.iter("Attack_Pattern"):
        raw_id = (node.get("ID") or "").strip()
        if raw_id.isdigit():
            statuses[f"CAPEC-{raw_id}"] = (node.get("Status") or "UNKNOWN").strip() or "UNKNOWN"
    return statuses


def verify_example_labels(path: Path, cases: list[dict[str, Any]]) -> dict[str, str]:
    root = _strip_namespaces(ElementTree.parse(path).getroot())
    examples: dict[str, list[str]] = {}
    for node in root.iter("Attack_Pattern"):
        raw_id = (node.get("ID") or "").strip()
        if not raw_id.isdigit():
            continue
        texts = []
        container = node.find("Example_Instances")
        if container is not None:
            texts = [
                re.sub(r"\s+", " ", " ".join(item.itertext())).strip().casefold()
                for item in container
            ]
        examples[f"CAPEC-{raw_id}"] = texts
    verified: dict[str, str] = {}
    for case in cases:
        evidence = case.get("label_evidence") or []
        labels = case.get("capec_label") or []
        valid = bool(evidence) and {item.get("capec_id") for item in evidence} == set(labels)
        for item in evidence:
            capec_id = item.get("capec_id", "")
            phrase = re.sub(r"\s+", " ", str(item.get("text") or "")).strip().casefold()
            # The benchmark builder stores only the first 400 characters of an
            # Example_Instance. Verify that excerpt and CVE citation both occur
            # in the same complete source example; the citation may be beyond
            # the stored excerpt.
            cve_id = case.get("cve_id", "").casefold()
            valid = (
                valid
                and bool(phrase)
                and any(
                    phrase in full_example and cve_id in full_example
                    for full_example in examples.get(capec_id, [])
                )
            )
        verified[case["case_id"]] = (
            "VERIFIED_IN_LOCAL_CAPEC_SNAPSHOT" if valid else "UNVERIFIED_LABEL"
        )
    return verified


class UnifiedTfidf:
    """One fixed global vocabulary and one text normalization for all cases."""

    method = "unified_tfidf_v1"

    def __init__(self, documents: dict[str, Any]) -> None:
        self.ids = sorted(documents, key=numeric_capec_key)
        texts = [
            normalize_unified(
                f"{capec_id} {documents[capec_id].name} {documents[capec_id].description}"
            )
            for capec_id in self.ids
        ]
        self.vectorizer = TfidfVectorizer(
            ngram_range=(1, 2),
            sublinear_tf=True,
            stop_words=sorted(STOPWORDS),
            token_pattern=r"(?u)\b\w+\b",
        )
        self.vectorizer.fit(texts)
        self.matrix = self.vectorizer.transform(texts)
        self.positions = {capec_id: i for i, capec_id in enumerate(self.ids)}

    def score(self, query: str, candidates: list[str]) -> dict[str, float]:
        ids = sorted(set(candidates) & self.positions.keys(), key=numeric_capec_key)
        if not ids or not tokenize(normalize_unified(query)):
            return {}
        query_vector = self.vectorizer.transform([normalize_unified(query)])
        matrix = self.matrix[[self.positions[capec_id] for capec_id in ids]]
        values = cosine_similarity(query_vector, matrix)[0]
        return {capec_id: float(score) for capec_id, score in zip(ids, values, strict=True)}


def rank_scores(scores: dict[str, float]) -> list[str]:
    return [
        capec_id
        for capec_id in sorted(scores, key=lambda item: (-scores[item], numeric_capec_key(item)))
        if scores[capec_id] > 0.0
    ]


def metric_summary(rows: list[dict[str, Any]], method: str, k_values=(3, 5)) -> dict[str, Any]:
    eligible = [
        row for row in rows if row["label_verification"] == "VERIFIED_IN_LOCAL_CAPEC_SNAPSHOT"
    ]
    reachable = [row for row in eligible if row["label_reachable"]]
    ranks: list[int] = []
    for row in eligible:
        ranked = row["rankings"][method]
        labels = set(row["labels"])
        rank = next((i for i, capec_id in enumerate(ranked, 1) if capec_id in labels), None)
        if rank is not None:
            ranks.append(rank)
    result: dict[str, Any] = {
        "cases": len(eligible),
        "candidate_coverage_cases": sum(row["label_reachable"] for row in eligible),
        "candidate_coverage_rate": round(
            sum(row["label_reachable"] for row in eligible) / len(eligible), 4
        )
        if eligible
        else None,
        "unreachable_label_count": sum(row["unreachable_label_count"] for row in eligible),
        "label_count": sum(len(row["labels"]) for row in eligible),
        "top1_correct": sum(
            bool(row["rankings"][method] and row["rankings"][method][0] in row["labels"])
            for row in eligible
        ),
        "top1_rate_all_labeled": round(
            sum(
                bool(row["rankings"][method] and row["rankings"][method][0] in row["labels"])
                for row in eligible
            )
            / len(eligible),
            4,
        )
        if eligible
        else None,
        "top1_correct_reachable": sum(
            bool(row["rankings"][method] and row["rankings"][method][0] in row["labels"])
            for row in reachable
        ),
        "reachable_cases": len(reachable),
        "recall": {},
        "mrr_reachable": round(mean(1 / rank for rank in ranks), 4) if ranks else None,
        "mean_rank_reachable": round(mean(ranks), 4) if ranks else None,
        "median_rank_reachable": median(ranks) if ranks else None,
    }
    for k in k_values:
        hits = sum(bool(set(row["rankings"][method][:k]) & set(row["labels"])) for row in eligible)
        result["recall"][f"recall_at_{k}"] = {
            "hits": hits,
            "denominator": len(eligible),
            "rate": round(hits / len(eligible), 4) if eligible else None,
        }
    return result


def score_tie_rate(row: dict[str, Any], scores: dict[str, float], method: str) -> bool:
    ids = row["rankings"][method]
    values = [scores.get(capec_id) for capec_id in ids]
    return any(
        a is not None and b is not None and abs(a - b) <= 1e-12
        for i, a in enumerate(values)
        for b in values[i + 1 :]
    )


def evaluate(args: argparse.Namespace) -> dict[str, Any]:
    for path in (args.capec, args.processed_capec, args.benchmark):
        if not path.is_file():
            raise ValueError(f"input file not found: {path}")
    try:
        benchmark = json.loads(args.benchmark.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read benchmark JSON: {exc}") from exc
    if benchmark.get("kind") != "independent":
        raise ValueError(
            "primary evaluator requires kind='independent'; circular benchmarks are not accepted"
        )
    cases = benchmark.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("benchmark must contain a nonempty cases list")
    for i, case in enumerate(cases):
        required = ("case_id", "cve_id", "query", "cwe_ids", "capec_label", "candidates")
        if not isinstance(case, dict) or any(key not in case for key in required):
            raise ValueError(f"case {i} is missing required fields")
        if not isinstance(case["query"], str) or not isinstance(case["cwe_ids"], list):
            raise TypeError(f"case {i} has invalid query/CWE field types")
        if not isinstance(case["capec_label"], list) or not isinstance(case["candidates"], list):
            raise TypeError(f"case {i} has invalid label/candidate field types")

    capec_records = parse_capec_xml(args.capec)
    processed_records = json.loads(args.processed_capec.read_text(encoding="utf-8"))
    by_id = {record.capec_id: record for record in capec_records}
    if len(by_id) != len(capec_records):
        raise ValueError("CAPEC source contains duplicate normalized IDs")
    if {row["capec_id"]: row for row in processed_records} != {
        record.capec_id: record.model_dump(mode="json") for record in capec_records
    }:
        raise ValueError("processed CAPEC catalog does not match the current CAPEC XML parse")
    status = load_statuses(args.capec)
    index = build_capec_index(parse_capec_related_weaknesses(args.capec), source=str(args.capec))
    flask = TfidfCapecSelector(by_id)
    unified = UnifiedTfidf(by_id)
    label_status = verify_example_labels(args.capec, cases)

    rows = []
    score_cache: dict[str, dict[str, dict[str, float]]] = {}
    for case in cases:
        candidate_ids = list(case["candidates"])
        if any(capec_id not in by_id for capec_id in candidate_ids + case["capec_label"]):
            raise ValueError(f"unknown CAPEC id in case {case['case_id']}")
        current_candidates = index.candidates_for_cwes(case["cwe_ids"])
        if set(candidate_ids) != set(current_candidates):
            raise ValueError(
                f"stored candidate pool differs from current CAPEC source: {case['case_id']}"
            )

        flask_scores = flask.scores(case["query"], candidate_ids)
        fastapi_pairs = rank_candidates(case["query"], case["cwe_ids"], method="tfidf", index=index)
        fastapi_scores = dict(fastapi_pairs)
        unified_scores = unified.score(case["query"], candidate_ids)
        score_cache[case["case_id"]] = {
            "flask_tfidf": flask_scores,
            "fastapi_tfidf": fastapi_scores,
            "unified_tfidf": unified_scores,
            "direct_relation": {capec_id: 0.0 for capec_id in set(candidate_ids)},
        }
        rankings = {
            "flask_tfidf": rank_scores(flask_scores),
            "fastapi_tfidf": [capec_id for capec_id, _ in fastapi_pairs],
            "direct_relation": sorted(set(candidate_ids), key=numeric_capec_key),
            "unified_tfidf": rank_scores(unified_scores),
        }
        labels = list(case["capec_label"])
        rows.append(
            {
                "case_id": case["case_id"],
                "cve_id": case["cve_id"],
                "cwe_ids": case["cwe_ids"],
                "query": case["query"],
                "candidates": sorted(set(candidate_ids), key=numeric_capec_key),
                "labels": labels,
                "label_verification": label_status[case["case_id"]],
                "label_statuses": sorted({status.get(label, "UNKNOWN") for label in labels}),
                "label_reachable": bool(set(labels) & set(candidate_ids)),
                "unreachable_label_count": len(set(labels) - set(candidate_ids)),
                "rankings": rankings,
            }
        )

    metrics = {name: metric_summary(rows, name) for name in METHOD_NAMES}
    tie_rates = {}
    for method in METHOD_NAMES:
        cases_with_ties = sum(
            score_tie_rate(row, score_cache[row["case_id"]][method], method) for row in rows
        )
        tie_rates[method] = {
            "cases_with_score_ties": cases_with_ties,
            "cases": len(rows),
            "rate": round(cases_with_ties / len(rows), 4),
        }

    status_policies = status_policy_evaluation(rows, score_cache, status)
    stability = stability_evaluation(cases, rows, score_cache, flask, index, unified)
    stratified = stratified_metrics(rows, status)
    input_hashes = {
        str(path.relative_to(ROOT)): sha256(path)
        for path in (args.capec, args.processed_capec, args.benchmark)
    }
    label_verified = sum(
        row["label_verification"] == "VERIFIED_IN_LOCAL_CAPEC_SNAPSHOT" for row in rows
    )
    return {
        "protocol": "CAPEC-RANKING-C3-v1",
        "dataset": {
            "path": str(args.benchmark.relative_to(ROOT)),
            "sha256": input_hashes[str(args.benchmark.relative_to(ROOT))],
            "cases": len(cases),
            "labels_verified_against_local_CAPEC_examples": label_verified,
            "label_source": benchmark.get("labels_source"),
            "candidate_source": benchmark.get("candidate_source"),
        },
        "inputs_sha256": input_hashes,
        "methodology": {
            "candidate_pool": "stored pool validated equal to current CAPEC XML CWE relation expansion for every case",
            "status_policy_main": "include all statuses; status comparisons are separate",
            "unverified_labels": "excluded from all metric denominators",
            "top1": "a case hit if the first returned ranked CAPEC is any verified label; unreachable labels count as misses",
            "recall_at_k": "case-level hit rate: at least one verified label occurs within the first k returned candidates; denominator is all verified labeled cases",
            "mrr": "mean reciprocal rank over candidate-reachable cases only; coverage is reported separately",
            "direct_relation_baseline": "all direct CWE-linked candidates tie; numeric CAPEC ID is an explicit deterministic presentation order, not evidence of relevance",
            "tie_rate": "fraction of cases with any equal score (absolute tolerance 1e-12) among returned ranks",
        },
        "method_configs": method_configurations(),
        "metrics": metrics,
        "score_tie_rates": tie_rates,
        "status_policy_comparison": status_policies,
        "stratified_analysis": stratified,
        "stability": stability,
        "leakage_audit": leakage_audit(benchmark, cases, by_id),
        "circular_benchmark_diagnostic": circular_benchmark_diagnostic(
            ROOT / "evaluation/datasets/capec_benchmark.json", index
        ),
        "case_rows": rows,
    }


def method_configurations() -> dict[str, Any]:
    return {
        "flask_tfidf": {
            "implementation": "TfidfCapecSelector",
            "fit_scope": "all catalog CAPEC documents",
            "document_text": "capec_selection_text: name + description; no CAPEC ID",
            "query": "raw text",
            "vectorizer": "word TF-IDF; (1,2)-grams; sublinear_tf; project STOPWORDS; token_pattern (?u)\\b\\w+\\b",
            "sort": "descending cosine, numeric CAPEC ID; only positive scores returned for ranking metrics",
        },
        "fastapi_tfidf": {
            "implementation": "rank_candidates/tfidf_cosine_scores",
            "fit_scope": "candidate CAPEC documents for this query",
            "document_text": "CAPEC ID + description with name repeated three total times",
            "query": "split_camel_case then project tokenize validation",
            "vectorizer": "word TF-IDF; (1,2)-grams; sublinear_tf; project STOPWORDS; token_pattern (?u)\\b\\w+\\b",
            "sort": "descending cosine, lexical CAPEC ID; zero scores omitted",
        },
        "direct_relation": {
            "implementation": "evaluation baseline",
            "fit_scope": "not applicable",
            "document_text": "not used",
            "query": "not used",
            "score": "all direct candidates tie at 0 (no similarity score)",
            "sort": "numeric CAPEC ID for stable display; no relevance claim",
        },
        "unified_tfidf": {
            "implementation": "evaluation-only independent implementation",
            "fit_scope": "one fixed global catalog vocabulary",
            "document_text": "NFKC + camel-case split + CAPEC ID + name + description",
            "query": "same NFKC/camel-case normalization",
            "vectorizer": "word TF-IDF; (1,2)-grams; sublinear_tf; project STOPWORDS; token_pattern (?u)\\b\\w+\\b",
            "sort": "descending cosine, numeric CAPEC ID; only positive scores returned",
        },
    }


def status_policy_evaluation(rows, scores, statuses):
    outputs = []
    for policy in (
        "exclude_deprecated_obsolete",
        "demote_deprecated_obsolete",
        "include_unweighted",
    ):
        policy_rows = []
        removed_label_cases = 0
        removed_label_count = 0
        for row in rows:
            candidates = list(row["candidates"])
            labels = set(row["labels"])
            case_scores = scores[row["case_id"]]["unified_tfidf"]
            if policy == "exclude_deprecated_obsolete":
                eligible = [
                    cid for cid in candidates if statuses.get(cid, "UNKNOWN") not in STATUS_EXCLUDED
                ]
                # Count only labels that were candidates before applying the
                # status filter. Labels already unreachable due to CWE->CAPEC
                # candidate generation are a separate coverage issue.
                removed = labels & (set(candidates) - set(eligible))
                if row["label_verification"] == "VERIFIED_IN_LOCAL_CAPEC_SNAPSHOT":
                    removed_label_cases += bool(removed)
                    removed_label_count += len(removed)
                ranked = sorted(
                    (cid for cid in eligible if case_scores.get(cid, 0.0) > 0),
                    key=lambda cid: (-case_scores[cid], numeric_capec_key(cid)),
                )
            elif policy == "demote_deprecated_obsolete":
                eligible = candidates
                tiers = {
                    "Stable": 0,
                    "Usable": 0,
                    "Draft": 1,
                    "UNKNOWN": 1,
                    "Deprecated": 2,
                    "Obsolete": 2,
                }
                ranked = sorted(
                    (cid for cid in eligible if case_scores.get(cid, 0.0) > 0),
                    key=lambda cid: (
                        tiers.get(statuses.get(cid, "UNKNOWN"), 1),
                        -case_scores[cid],
                        numeric_capec_key(cid),
                    ),
                )
            else:
                eligible = candidates
                ranked = rank_scores(case_scores)
            policy_rows.append(
                {
                    **row,
                    "rankings": {"policy": ranked},
                    "labels": row["labels"],
                    "label_reachable": bool(labels & set(eligible)),
                    "candidate_count": len(eligible),
                }
            )
        metrics = metric_summary(policy_rows, "policy")
        outputs.append(
            {
                "policy": policy,
                "eligible_candidate_count_total": sum(
                    row["candidate_count"] for row in policy_rows
                ),
                "mean_candidates_per_case": round(
                    mean(row["candidate_count"] for row in policy_rows), 4
                ),
                "labels_removed_from_candidate_pool_cases": removed_label_cases,
                "verified_labels_removed_from_candidate_pool": removed_label_count,
                **metrics,
            }
        )
    return outputs


def stability_evaluation(cases, rows, score_cache, flask, index, unified):
    results = {}
    for method in METHOD_NAMES:
        repeat_same = True
        reverse_same = True
        duplicate_same = True
        for case, row in zip(cases, rows, strict=True):
            baseline = row["rankings"][method]
            for _ in range(2):
                repeat_same &= baseline == compute_one(method, case, flask, index, unified)
            reversed_case = {
                **case,
                "cwe_ids": list(reversed(case["cwe_ids"])),
                "candidates": list(reversed(case["candidates"])),
            }
            reverse_same &= baseline == compute_one(method, reversed_case, flask, index, unified)
            duplicate_case = {
                **case,
                "candidates": case["candidates"] + case["candidates"][:1],
                "cwe_ids": case["cwe_ids"] + case["cwe_ids"][:1],
            }
            duplicate_same &= baseline == compute_one(method, duplicate_case, flask, index, unified)
        results[method] = {
            "three_runs_identical": repeat_same,
            "candidate_and_cwe_order_invariant": reverse_same,
            "duplicate_candidate_and_cwe_invariant": duplicate_same,
            "empty_candidate_result": compute_empty(method, flask, index, unified),
            "invalid_and_unknown_cwe_result": index.candidates_for_cwes(
                ["", "not-a-cwe", "CWE-99999999"]
            )
            == [],
        }
    return results


def compute_one(method, case, flask, index, unified):
    candidates = case["candidates"]
    if method == "flask_tfidf":
        return rank_scores(flask.scores(case["query"], candidates))
    if method == "fastapi_tfidf":
        return [
            cid
            for cid, _ in rank_candidates(
                case["query"], case["cwe_ids"], method="tfidf", index=index
            )
        ]
    if method == "direct_relation":
        return sorted(set(candidates), key=numeric_capec_key)
    return rank_scores(unified.score(case["query"], candidates))


def compute_empty(method, flask, index, unified):
    if method == "flask_tfidf":
        return flask.scores("", []) == {}
    if method == "fastapi_tfidf":
        return rank_candidates("", [], method="tfidf", index=index) == []
    if method == "direct_relation":
        return sorted(set(), key=numeric_capec_key) == []
    return unified.score("", []) == {}


def stratified_metrics(rows, statuses):
    def summarize(subset, method="unified_tfidf"):
        return metric_summary(subset, method) if subset else {"cases": 0}

    buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        count = len(row["candidates"])
        size_group = (
            "1" if count == 1 else "2-5" if count <= 5 else "6-20" if count <= 20 else ">20"
        )
        buckets[f"candidate_count:{size_group}"].append(row)
        cwe_group = "one_cwe" if len(row["cwe_ids"]) == 1 else "multiple_cwes"
        buckets[cwe_group].append(row)
        label_statuses = row["label_statuses"]
        status_group = (
            "label_deprecated_or_obsolete"
            if any(s in STATUS_EXCLUDED for s in label_statuses)
            else "label_other_status"
        )
        buckets[status_group].append(row)
    return {name: summarize(group) for name, group in sorted(buckets.items())}


def leakage_audit(benchmark, cases, documents):
    name_matches = []
    ids = 0
    for case in cases:
        query = case["query"].casefold()
        ids += bool(re.search(r"CAPEC-\d+", query, re.IGNORECASE))
        if any(
            len(record.name) >= 10 and record.name.casefold() in query
            for record in documents.values()
        ):
            name_matches.append(case["case_id"])
    return {
        "label_source": benchmark.get("labels_source"),
        "labels_generated_from_candidate_relations": False,
        "query_contains_capec_id_cases": ids,
        "query_contains_capec_name_phrase_cases": name_matches,
        "query_name_overlap_note": "Phrase overlap can occur naturally; no CAPEC IDs were found in these queries. Name overlap is reported as a lexical-overlap risk, not proof of label leakage.",
        "label_evidence_checked_against_local_xml_examples": True,
    }


def circular_benchmark_diagnostic(path: Path, index) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    cases = data.get("cases", [])
    checked = 0
    equal = 0
    for case in cases:
        cwes = case.get("label_source_cwe") or []
        if not cwes:
            continue
        checked += 1
        equal += set(case.get("capec_label") or []) == set(index.candidates_for_cwes(cwes))
    return {
        "path": str(path.relative_to(ROOT)),
        "cases": len(cases),
        "labels_equal_label_source_cwe_closure": equal,
        "cases_checked": checked,
        "classification": "RELATIONSHIP_DERIVED_CIRCULAR; diagnostic only, excluded from primary ranking metrics",
    }


def write_outputs(output_dir: Path, report: dict[str, Any]) -> None:
    if output_dir.exists():
        raise ValueError(f"refusing to overwrite existing output directory: {output_dir}")
    output_dir.mkdir(parents=True)
    (output_dir / "results.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    with (output_dir / "ranking-results.csv").open("w", newline="", encoding="utf-8") as handle:
        fields = [
            "method",
            "cases",
            "candidate_coverage_cases",
            "top1_correct",
            "top1_rate_all_labeled",
            "recall_at_3",
            "recall_at_5",
            "mrr_reachable",
            "mean_rank_reachable",
            "median_rank_reachable",
        ]
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for method, metrics in report["metrics"].items():
            writer.writerow(
                {
                    "method": method,
                    **{key: metrics.get(key) for key in fields[1:]},
                    "recall_at_3": metrics["recall"]["recall_at_3"]["rate"],
                    "recall_at_5": metrics["recall"]["recall_at_5"]["rate"],
                }
            )
    with (output_dir / "case-level-results.csv").open("w", newline="", encoding="utf-8") as handle:
        fields = [
            "case_id",
            "cve_id",
            "label_verification",
            "cwe_ids",
            "candidate_count",
            "labels",
            "label_statuses",
            "candidate_covered",
            *[f"{method}_top1" for method in METHOD_NAMES],
            *[f"{method}_rank" for method in METHOD_NAMES],
        ]
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in report["case_rows"]:
            labels = set(row["labels"])
            values = {
                "case_id": row["case_id"],
                "cve_id": row["cve_id"],
                "label_verification": row["label_verification"],
                "cwe_ids": ";".join(row["cwe_ids"]),
                "candidate_count": len(row["candidates"]),
                "labels": ";".join(row["labels"]),
                "label_statuses": ";".join(row["label_statuses"]),
                "candidate_covered": row["label_reachable"],
            }
            for method in METHOD_NAMES:
                ranked = row["rankings"][method]
                values[f"{method}_top1"] = ranked[0] if ranked else ""
                values[f"{method}_rank"] = next(
                    (i for i, item in enumerate(ranked, 1) if item in labels), ""
                )
            writer.writerow(values)
    with (output_dir / "coverage-analysis.csv").open("w", newline="", encoding="utf-8") as handle:
        fields = [
            "case_id",
            "cve_id",
            "cwe_ids",
            "candidate_count",
            "candidate_covered",
            "unreachable_label_count",
            "label_statuses",
            "candidate_source",
        ]
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in report["case_rows"]:
            writer.writerow(
                {
                    "case_id": row["case_id"],
                    "cve_id": row["cve_id"],
                    "cwe_ids": ";".join(row["cwe_ids"]),
                    "candidate_count": len(row["candidates"]),
                    "candidate_covered": row["label_reachable"],
                    "unreachable_label_count": row["unreachable_label_count"],
                    "label_statuses": ";".join(row["label_statuses"]),
                    "candidate_source": "direct CWE-CAPEC relation",
                }
            )
    with (output_dir / "status-policy-comparison.csv").open(
        "w", newline="", encoding="utf-8"
    ) as handle:
        policies = report["status_policy_comparison"]
        fields = list(policies[0]) if policies else []
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in policies:
            writer.writerow(
                {
                    key: json.dumps(value) if isinstance(value, (dict, list)) else value
                    for key, value in row.items()
                }
            )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--benchmark", type=Path, default=ROOT / "evaluation/datasets/capec_independent.json"
    )
    parser.add_argument("--capec", type=Path, default=ROOT / "data/raw/capec/capec_latest.xml")
    parser.add_argument(
        "--processed-capec", type=Path, default=ROOT / "data/processed/reproduction/capec.json"
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        help="New directory for JSON/CSV outputs; existing directory is rejected",
    )
    args = parser.parse_args()
    try:
        report = evaluate(args)
        if args.output_dir:
            write_outputs(args.output_dir, report)
            print(
                json.dumps(
                    {
                        "output_dir": str(args.output_dir),
                        "metrics": report["metrics"],
                        "stability": report["stability"],
                    },
                    indent=2,
                )
            )
        else:
            print(
                json.dumps(
                    {key: value for key, value in report.items() if key != "case_rows"},
                    indent=2,
                    ensure_ascii=False,
                )
            )
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
