"""Canonical CWE identifier normalization shared by CAPEC components."""

from __future__ import annotations

import re

_CWE = re.compile(r"^(?:CWE-)?(\d+)$", re.IGNORECASE)


def normalize_cwe_id(value: object) -> str | None:
    """Normalize a CWE number or CWE-prefixed identifier, rejecting other values."""
    if not isinstance(value, str):
        return None
    match = _CWE.fullmatch(value.strip())
    if not match:
        return None
    try:
        return f"CWE-{int(match.group(1))}"
    except ValueError:
        return None
