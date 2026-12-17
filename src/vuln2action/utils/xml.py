"""XML source normalisation shared by the MITRE catalog parsers."""

from __future__ import annotations

from pathlib import Path


def read_xml(source: str | bytes | Path) -> bytes:
    if isinstance(source, bytes):
        return source
    if isinstance(source, Path):
        return source.read_bytes()
    text = str(source)
    if text.lstrip().startswith("<"):
        return text.encode("utf-8")
    return Path(text).read_bytes()
