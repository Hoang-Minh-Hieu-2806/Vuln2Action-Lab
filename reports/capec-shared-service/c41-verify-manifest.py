"""Verify current C.4.1 evidence plus preservation of pre-existing artifacts."""

import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
manifest_path = ROOT / "reports/capec-shared-service/manifest.json"
manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
closure = manifest["phase_c41"]
baseline = json.loads((ROOT / closure["baseline"]).read_text(encoding="utf-8"))


def digest(path, *, index=False):
    raw = (
        subprocess.check_output(["git", "show", f":{path}"], cwd=ROOT)
        if index
        else (ROOT / path).read_bytes()
    )
    return hashlib.sha256(raw).hexdigest()


for row in closure["files"]:
    assert digest(row["path"], index=True) == row["sha256"], row["path"]
for row in manifest["dataset_identifiers"]:
    assert digest(row["path"]) == row["sha256"], row["path"]
allowed = set(closure["modified_preexisting_files"]) | {
    "reports/capec-shared-service/manifest.json"
}
concurrent = {
    row["path"]: row["sha256_at_commit_preparation"]
    for row in closure["excluded_concurrent_changes"]
}
preserved = 0
for path, expected in baseline["hashes"].items():
    if path in concurrent:
        assert digest(path) == concurrent[path], f"Concurrent change was modified: {path}"
    elif path not in allowed:
        assert digest(path) == expected, f"Preservation violation: {path}"
        preserved += 1
drift = {r["path"]: r for r in closure["historical_manifest_drift_at_preflight"]}
for row in manifest["files"]:
    at_start = baseline["hashes"][row["path"]]
    if at_start != row["sha256"]:
        assert drift[row["path"]]["preflight_sha256"] == at_start
        assert drift[row["path"]]["historical_sha256"] == row["sha256"]
reference = json.loads((ROOT / "tests/fixtures/capec_c41_legacy.json").read_text(encoding="utf-8"))
for path, expected in reference["source_hashes"].items():
    assert (
        hashlib.sha256((ROOT / path).read_bytes().replace(b"\r\n", b"\n")).hexdigest() == expected
    ), path
print(f"Current C.4.1 hashes: {len(closure['files'])} verified")
print(f"Dataset hashes: {len(manifest['dataset_identifiers'])} verified")
print(f"Pre-existing untouched files: {preserved} verified")
print(f"Pinned legacy source hashes: {len(reference['source_hashes'])} verified")
print(
    f"Historical preflight manifest drift: {len(drift)} explicitly retained (not claimed current)"
)
