"""Compute Stage-2 diagnostics from saved predictions (no model inference).

Supports both seed-43 legacy predictions and seed-46 v2 predictions. It checks
split membership when assignments are supplied, recomputes local metrics,
phase-level metrics, majority-reference baseline and parser non-empty counts.
"""

from __future__ import annotations

import argparse
import collections
import json
import re
import sys
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[1]
for _entry in (_ROOT, _ROOT / "src"):
    if str(_entry) not in sys.path:
        sys.path.insert(0, str(_entry))

from evaluation.generation import metrics as M
from vuln2action.generation.stage2 import parse_technique_phases
from vuln2action.utils.filesystem import resolve_path

_PHASE_RE = re.compile(r"(Explore|Experiment|Exploit)\s*:", re.IGNORECASE)


def _phase_bodies(text: str) -> dict[str, str]:
    markers = list(_PHASE_RE.finditer(text or ""))
    result: dict[str, list[str]] = {}
    for index, marker in enumerate(markers):
        end = markers[index + 1].start() if index + 1 < len(markers) else len(text)
        body = " ".join(text[marker.end() : end].split())
        if body:
            result.setdefault(marker.group(1).capitalize(), []).append(body)
    return {name: " ; ".join(values) for name, values in result.items()}


def _phase_sequence(text: str) -> tuple[str, ...]:
    return tuple(match.group(1).capitalize() for match in _PHASE_RE.finditer(text or ""))


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--predictions", required=True)
    parser.add_argument("--metrics")
    parser.add_argument("--assignments")
    parser.add_argument("--expected-split", default="test")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    predictions_path = resolve_path(args.predictions)
    rows = [
        json.loads(line)
        for line in predictions_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if not rows:
        parser.error("predictions file is empty")
    preds = [str(row["prediction"]) for row in rows]
    refs = [str(row["reference"]) for row in rows]

    membership: dict[str, Any] | None = None
    if args.assignments:
        split_of: dict[str, str] = {}
        for line in resolve_path(args.assignments).read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            item = json.loads(line)
            split_of[str(item["cve_id"])] = str(item["split"])
        counts: collections.Counter[str] = collections.Counter()
        missing = 0
        for row in rows:
            split = split_of.get(str(row["cve_id"]))
            if split is None:
                missing += 1
            else:
                counts[split] += 1
        membership = {
            "rows": len(rows),
            "split_counts": dict(counts),
            "missing_cve": missing,
            "all_expected_split": missing == 0
            and set(counts) == {args.expected_split}
            and counts[args.expected_split] == len(rows),
        }

    score_rows = [M.score_flow(pred, ref) for pred, ref in zip(preds, refs, strict=True)]
    diagnostics: dict[str, dict[str, Any]] = {}
    for key in score_rows[0]:
        values = [row[key] for row in score_rows if row[key] is not None]
        diagnostics[key] = {
            "mean": round(sum(values) / len(values), 4) if values else None,
            "n": len(values),
        }
    sentence_bleu = sum(M.bleu(p, r)["bleu"] for p, r in zip(preds, refs)) / len(rows)
    corpus_bleu = M.corpus_bleu(preds, refs)["bleu"]

    phase_metrics: dict[str, dict[str, Any]] = {}
    for phase in ("Explore", "Experiment", "Exploit"):
        bleus: list[float] = []
        rouges: list[float] = []
        for pred, ref in zip(preds, refs, strict=True):
            pred_body = _phase_bodies(pred).get(phase)
            ref_body = _phase_bodies(ref).get(phase)
            if pred_body and ref_body:
                bleus.append(M.bleu(pred_body, ref_body)["bleu"])
                rouges.append(M.rouge_l(pred_body, ref_body)["f1"])
        phase_metrics[phase] = {
            "n": len(bleus),
            "bleu_mean": round(sum(bleus) / len(bleus), 4) if bleus else None,
            "rougeL_f1_mean": round(sum(rouges) / len(rouges), 4) if rouges else None,
        }

    ref_counts = collections.Counter(refs)
    pred_counts = collections.Counter(preds)
    top_ref, top_ref_n = ref_counts.most_common(1)[0]
    top_pred, top_pred_n = pred_counts.most_common(1)[0]
    base_bleus = [M.bleu(top_ref, ref)["bleu"] for ref in refs]
    base_rouges = [M.rouge_l(top_ref, ref)["f1"] for ref in refs]
    parser_counts = collections.Counter()
    for pred in preds:
        parsed = parse_technique_phases(pred)
        for phase in ("Explore", "Experiment", "Exploit"):
            if parsed.get(phase):
                parser_counts[phase] += 1
        if parsed.get("Unphased"):
            parser_counts["Unphased"] += 1

    report: dict[str, Any] = {
        "source": str(predictions_path),
        "rows": len(rows),
        "unique_cve": len({str(row["cve_id"]) for row in rows}),
        "membership": membership,
        "unique_predictions": len(pred_counts),
        "unique_references": len(ref_counts),
        "exact_match": sum(p.strip() == r.strip() for p, r in zip(preds, refs, strict=True)),
        "prediction_top1_frequency": top_pred_n,
        "prediction_top1_share": round(top_pred_n / len(rows), 4),
        "prediction_top5_share": round(
            sum(n for _, n in pred_counts.most_common(5)) / len(rows), 4
        ),
        "reference_top1_frequency": top_ref_n,
        "reference_top1_share": round(top_ref_n / len(rows), 4),
        "reference_top5_share": round(
            sum(n for _, n in ref_counts.most_common(5)) / len(rows), 4
        ),
        "recorded_metrics": (
            json.loads(resolve_path(args.metrics).read_text(encoding="utf-8"))
            if args.metrics
            else None
        ),
        "recomputed_local_metrics": {
            "sentence_bleu_mean": round(sentence_bleu, 4),
            "corpus_bleu": round(corpus_bleu, 4),
            "rouge1_f1_mean": diagnostics["rouge1"]["mean"],
            "rouge2_f1_mean": diagnostics["rouge2"]["mean"],
            "rougeL_f1_mean": diagnostics["rougeL"]["mean"],
        },
        "phase_metrics": phase_metrics,
        "phase_sequence_diagnostics": {
            "rows": len(rows),
            "all_predictions_exact_three_phase_order": sum(
                _phase_sequence(p) == ("Explore", "Experiment", "Exploit") for p in preds
            ),
            "all_references_exact_three_phase_order": sum(
                _phase_sequence(r) == ("Explore", "Experiment", "Exploit") for r in refs
            ),
            "unique_prediction_phase_sequences": len({_phase_sequence(p) for p in preds}),
            "unique_reference_phase_sequences": len({_phase_sequence(r) for r in refs}),
        },
        "majority_reference_baseline": {
            "reference": top_ref,
            "rows_with_that_reference": top_ref_n,
            "share": round(top_ref_n / len(rows), 4),
            "sentence_bleu": round(sum(base_bleus) / len(rows), 4),
            "rougeL_f1": round(sum(base_rouges) / len(rows), 4),
        },
        "stage2_parser_nonempty_rows": dict(parser_counts),
        "note": (
            "Offline recomputation from saved predictions; no model inference. "
            "Text metrics only; not a verified mapping or human evaluation."
        ),
    }
    out = resolve_path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        f"rows={report['rows']} unique_pred={report['unique_predictions']} "
        f"unique_ref={report['unique_references']} "
        f"bleu={report['recomputed_local_metrics']['sentence_bleu_mean']} "
        f"rougeL={report['recomputed_local_metrics']['rougeL_f1_mean']} "
        f"membership={membership['all_expected_split'] if membership else None}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
