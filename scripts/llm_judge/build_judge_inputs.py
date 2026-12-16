"""Build frozen, reviewer-visible inputs for the supplementary LLM judge."""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import random
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
EVAL_DIR = REPO_ROOT / "reports" / "llm-judge-evaluation"
HUMAN_DIR = REPO_ROOT / "reports" / "human-evaluation"
PROTOCOL_COMMIT = "c76d4c0b0a7f0f9447165c57b6b18df4b5fd9311"
PROTOCOL_SHA256 = "9dd41058c5e074bacb545c842ae9810aea40180f43091045f706bddc36f2989a"
VISIBLE_COLUMNS = (
    "case_id",
    "cve_id",
    "cve_description",
    "cwe_context_from_capec",
    "capec_id",
    "capec_name",
    "capec_description",
    "generated_flow",
)
SEEDS = {1: 101, 2: 102, 3: 103}
DUPLICATE_COUNT = 3


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_csv_sha256(path: Path) -> str:
    """Hash UTF-8-SIG CSV cells serialized with BOM and CRLF record endings.

    Newline styles inside a parsed cell are normalized to LF so Windows Git
    checkout conversion does not alter the canonical logical CSV content.
    """
    with path.open(encoding="utf-8-sig", newline="") as handle:
        text = handle.read()
    rows = list(csv.reader(io.StringIO(text, newline="")))
    normalized = [[cell.replace("\r\n", "\n").replace("\r", "\n") for cell in row] for row in rows]
    output = io.StringIO(newline="")
    writer = csv.writer(
        output,
        lineterminator="\r\n",
        quoting=csv.QUOTE_MINIMAL,
    )
    writer.writerows(normalized)
    return sha256_bytes(b"\xef\xbb\xbf" + output.getvalue().encode("utf-8"))


def _read_manifest() -> dict[str, Any]:
    return json.loads((HUMAN_DIR / "reviewer-package-hashes.json").read_text(encoding="utf-8"))


def verify_package_hashes() -> dict[str, Any]:
    """Verify manifest inputs without parsing the blinded reference key."""
    manifest = _read_manifest()
    results: dict[str, Any] = {}
    for name, expected_meta in manifest["files"].items():
        path = HUMAN_DIR / name
        expected = expected_meta["sha256"]
        raw_digest = sha256_bytes(path.read_bytes())
        item: dict[str, Any] = {
            "expected_manifest_sha256": expected,
            "raw_sha256": raw_digest,
            "raw_match": raw_digest == expected,
        }
        if path.suffix.lower() == ".csv":
            canonical = canonical_csv_sha256(path)
            item["canonical_csv_sha256"] = canonical
            item["canonical_match"] = canonical == expected
            # The blank legacy score form predates canonical BOM/CRLF hashing.
            # Its manifest hash is its LF serialization; keep that verification
            # explicit and never rewrite the protected human package.
            if name == "reviewer-score-sheet-template.csv" and not item["canonical_match"]:
                lf_bytes = path.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")
                item["legacy_lf_sha256"] = sha256_bytes(lf_bytes)
                item["legacy_lf_match"] = item["legacy_lf_sha256"] == expected
                item["verification_mode"] = "legacy LF manifest; canonical hash reported separately"
                item["verified"] = item["legacy_lf_match"]
            else:
                item["verification_mode"] = "canonical CSV"
                item["verified"] = item["canonical_match"]
        else:
            normalized = path.read_bytes().replace(b"\r\n", b"\n")
            item["lf_normalized_sha256"] = sha256_bytes(normalized)
            item["lf_normalized_match"] = item["lf_normalized_sha256"] == expected
            item["verification_mode"] = "raw or LF-normalized non-CSV"
            item["verified"] = item["raw_match"] or item["lf_normalized_match"]
        results[name] = item
    failures = [name for name, result in results.items() if not result["verified"]]
    if failures:
        detail = {name: results[name] for name in failures}
        raise ValueError(f"Human package manifest verification failed: {detail}")
    return results


def verify_frozen_protocol() -> str:
    protocol = EVAL_DIR / "protocol.md"
    normalized_protocol = protocol.read_bytes().replace(b"\r\n", b"\n")
    digest = sha256_bytes(normalized_protocol)
    if not PROTOCOL_SHA256:
        raise RuntimeError("Protocol hash lock has not been finalized in the committed builder")
    if digest != PROTOCOL_SHA256:
        raise RuntimeError("protocol.md hash differs from the frozen protocol hash")
    return digest


def verify_pass_input(pass_id: str) -> dict[str, Any]:
    verify_frozen_protocol()
    if pass_id not in {f"llm-judge-pass-{number}" for number in (1, 2, 3)}:
        raise ValueError("Invalid judge pass ID")
    pass_dir = EVAL_DIR / "inputs" / pass_id.removeprefix("llm-judge-")
    manifest_path = pass_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if (
        manifest.get("pass_id") != pass_id
        or manifest.get("protocol_commit") != PROTOCOL_COMMIT
        or manifest.get("protocol_sha256") != PROTOCOL_SHA256
    ):
        raise RuntimeError("Input manifest protocol commit/hash differs from frozen protocol")
    return manifest


def _load_visible_rows() -> list[dict[str, str]]:
    with (HUMAN_DIR / "pilot-dataset.csv").open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        missing = set(VISIBLE_COLUMNS) - set(reader.fieldnames or [])
        if missing:
            raise ValueError(f"Pilot dataset is missing visible columns: {sorted(missing)}")
        rows = [{column: row[column] for column in VISIBLE_COLUMNS} for row in reader]
    if len(rows) != 20 or len({row["case_id"] for row in rows}) != 20:
        raise ValueError("Expected exactly 20 unique pilot cases")
    return rows


def _prompt_template() -> str:
    text = (EVAL_DIR / "protocol.md").read_text(encoding="utf-8-sig")
    start = "```text\nYou are performing a supplementary automated LLM-judge assessment"
    end = "\n```\n\nThe prompt will be stored"
    section = text.split(start, 1)[1].split(end, 1)[0]
    return "You are performing a supplementary automated LLM-judge assessment" + section


def build_inputs() -> dict[str, Any]:
    protocol_hash = verify_frozen_protocol()
    hashes = verify_package_hashes()
    rows = _load_visible_rows()
    template = _prompt_template()
    input_root = EVAL_DIR / "inputs"
    input_root.mkdir(parents=True, exist_ok=True)
    output: dict[str, Any] = {
        "protocol_commit": PROTOCOL_COMMIT,
        "protocol_sha256": protocol_hash,
        "package_hashes": hashes,
        "passes": {},
    }
    for pass_number, seed in SEEDS.items():
        ordered = list(rows)
        random.Random(seed).shuffle(ordered)
        probe_indices = sorted(random.Random(seed + 1000).sample(range(20), DUPLICATE_COUNT))
        pass_dir = input_root / f"pass-{pass_number}"
        pass_dir.mkdir(parents=True, exist_ok=True)
        payloads: list[dict[str, Any]] = []
        for position, row in enumerate(ordered):
            payloads.append({"case_id": row["case_id"], "case": row, "duplicate_of": None})
            if position in probe_indices:
                duplicate_label = f"DUP{probe_indices.index(position) + 1:02d}"
                duplicated = {**row, "case_id": duplicate_label}
                payloads.append(
                    {
                        "case_id": duplicate_label,
                        "case": duplicated,
                        "duplicate_of": row["case_id"],
                    }
                )
        with (pass_dir / "prompts.jsonl").open("w", encoding="utf-8", newline="\n") as handle:
            for item in payloads:
                prompt = template.replace(
                    "{{CASE_JSON}}", json.dumps(item["case"], ensure_ascii=False)
                )
                handle.write(
                    json.dumps({"case_id": item["case_id"], "prompt": prompt}, ensure_ascii=False)
                    + "\n"
                )
        manifest = {
            "pass_id": f"llm-judge-pass-{pass_number}",
            "seed": seed,
            "protocol_commit": PROTOCOL_COMMIT,
            "protocol_sha256": protocol_hash,
            "case_count_including_duplicates": len(payloads),
            "unique_case_count": 20,
            "duplicate_probe_map": {
                item["case_id"]: item["duplicate_of"] for item in payloads if item["duplicate_of"]
            },
            "case_order": [item["case_id"] for item in payloads],
        }
        (pass_dir / "manifest.json").write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        output["passes"][manifest["pass_id"]] = manifest
    (input_root / "build-manifest.json").write_text(
        json.dumps(output, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (EVAL_DIR / "prompts").mkdir(exist_ok=True)
    (EVAL_DIR / "prompts" / "prompt-v1.txt").write_text(template, encoding="utf-8")
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    result = build_inputs()
    print(
        json.dumps({"protocol_commit": result["protocol_commit"], "passes": list(result["passes"])})
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
