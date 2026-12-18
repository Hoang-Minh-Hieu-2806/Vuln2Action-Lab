"""Stage-2 T5 exploit-technique suggestions.

Stage 2 is fine-tuned on ``target_exploit_techniques``: given a CVE description it
writes Explore/Experiment/Exploit phase text referencing exploit techniques. Its
output is a *candidate mapping* for presentation; it is never a verified
CVE-to-CAPEC or CVE-to-ExploitDB association.
"""

from __future__ import annotations

import re
from typing import Any

from vuln2action.domain import CveRecord
from vuln2action.generation.t5 import T5Generator, checkpoint_provenance

PHASES = ("Explore", "Experiment", "Exploit")
_PHASE_MARKER = re.compile(r"(Explore|Experiment|Exploit)\s*:\s*", re.IGNORECASE)


def parse_technique_phases(text: str) -> dict[str, list[str]]:
    """Split raw model text into phase -> technique strings.

    Entries are separated by ``;`` inside a phase. Unknown text before the first
    phase marker is kept under ``"Unphased"`` so nothing the model wrote is lost.
    """
    phases: dict[str, list[str]] = {phase: [] for phase in PHASES}
    markers = list(_PHASE_MARKER.finditer(text))
    leading = text[: markers[0].start()] if markers else text
    if leading.strip():
        phases["Unphased"] = _entries(leading)
    for index, marker in enumerate(markers):
        end = markers[index + 1].start() if index + 1 < len(markers) else len(text)
        name = marker.group(1).capitalize()
        phases[name].extend(_entries(text[marker.end() : end]))
    return phases


def _entries(chunk: str) -> list[str]:
    return [" ".join(item.split()) for item in chunk.split(";") if item.strip()]


class Stage2TechniqueGenerator(T5Generator):
    """Stage-2 checkpoint presented as a labelled candidate-mapping suggester."""

    name = "t5-stage2"

    def __init__(self, settings: Any | None = None, **kwargs: Any) -> None:
        if settings is None:
            from vuln2action.config import load_model_settings

            # Stage 2 was trained with max_target_length=128; a longer cap only adds
            # repetition after the model's trained horizon.
            settings = load_model_settings().providers.t5.model_copy(update={"max_new_tokens": 128})
        super().__init__(settings, **kwargs)

    def suggest(self, cve: CveRecord) -> dict[str, Any]:
        """Generate phase techniques for one CVE; raises T5UnavailableError when blocked."""
        flow = self.generate_flow(cve, [])
        provenance = checkpoint_provenance(self.checkpoint)
        return {
            "status": "STAGE2_MODEL_OUTPUT",
            "label": "Candidate exploit-technique suggestions from the Stage-2 T5 checkpoint.",
            "verified_mapping": False,
            "cve_id": cve.cve_id,
            "input_protocol": "CVE description only (Stage 2 training input)",
            "phases": parse_technique_phases(flow.text),
            "raw_text": flow.text,
            "checkpoint_id": provenance["checkpoint_id"] or flow.checkpoint,
            "checkpoint_sha256": provenance["sha256"],
            "checkpoint_provenance_status": provenance["status"],
            "generation_metadata": flow.metadata,
        }
