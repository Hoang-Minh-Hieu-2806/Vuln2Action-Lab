from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROTECTED_FILES = {
    "src/vuln2action/reproduction/validator.py": "656ca70f2c12486529ecd7064daf8a10e9721223a7dbe56e95477d84da2c0a10",
    "src/vuln2action/reproduction/planner.py": "ad67114f77359d54f5fd857c0cd23a39ba093a4303f4df863e3c7bcbd35d8215",
}
LABS_TREE_SHA256 = "0a0e6319aee59d41fb8dd71a00c02d97d367a61d8affaba8852e3d6866b43d3d"


def _normalized_bytes(path: Path) -> bytes:
    return path.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def test_protected_reproduction_files_match_baseline() -> None:
    for relative_path, expected in PROTECTED_FILES.items():
        actual = hashlib.sha256(_normalized_bytes(ROOT / relative_path)).hexdigest()
        assert actual == expected, f"Protected file changed: {relative_path}"


def test_labs_tree_matches_baseline() -> None:
    lab_root = ROOT / "labs"
    tracked = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "labs"],
        cwd=ROOT,
        capture_output=True,
        check=True,
    ).stdout.split(b"\0")
    files = sorted(
        (ROOT / relative.decode("utf-8") for relative in tracked if relative),
        key=lambda path: path.relative_to(lab_root).as_posix(),
    )
    digest = hashlib.sha256()
    for path in files:
        relative_path = path.relative_to(lab_root).as_posix().encode()
        content = _normalized_bytes(path)
        digest.update(len(relative_path).to_bytes(8, "big"))
        digest.update(relative_path)
        digest.update(len(content).to_bytes(8, "big"))
        digest.update(content)

    assert digest.hexdigest() == LABS_TREE_SHA256
