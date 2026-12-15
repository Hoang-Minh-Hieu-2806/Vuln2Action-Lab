from __future__ import annotations

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROTECTED_FILES = {
    "src/vuln2action/reproduction/executor.py": "aefea32b2810237f656fbe7309edc993c9de1d7669624da8134147a7ec104792",
    "src/vuln2action/reproduction/validator.py": "656ca70f2c12486529ecd7064daf8a10e9721223a7dbe56e95477d84da2c0a10",
    "src/vuln2action/reproduction/planner.py": "ad67114f77359d54f5fd857c0cd23a39ba093a4303f4df863e3c7bcbd35d8215",
}
LABS_TREE_SHA256 = "37e6e77dbbbd9f4d46cd914dcc351d504142254009e7e0b62468e722e509c437"


def _normalized_bytes(path: Path) -> bytes:
    return path.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def test_protected_reproduction_files_match_baseline() -> None:
    for relative_path, expected in PROTECTED_FILES.items():
        actual = hashlib.sha256(_normalized_bytes(ROOT / relative_path)).hexdigest()
        assert actual == expected, f"Protected file changed: {relative_path}"


def test_labs_tree_matches_baseline() -> None:
    files = sorted(path for path in (ROOT / "labs").rglob("*") if path.is_file())
    digest = hashlib.sha256()
    for path in files:
        relative_path = path.relative_to(ROOT / "labs").as_posix().encode()
        content = _normalized_bytes(path)
        digest.update(len(relative_path).to_bytes(8, "big"))
        digest.update(relative_path)
        digest.update(len(content).to_bytes(8, "big"))
        digest.update(content)

    assert digest.hexdigest() == LABS_TREE_SHA256
