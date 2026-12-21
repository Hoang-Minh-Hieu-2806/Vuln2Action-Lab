"""PoC drafts stay local, non-executed and free of weaponized content."""

import re

from vuln2action.domain import Workflow, WorkflowStep
from vuln2action.generation.poc import build_poc_draft

BANNED = re.compile(
    r"reverse shell|bash -i|nc -e|/bin/sh|rm -rf|base64 -d|meterpreter|powershell|chmod \+x",
    re.IGNORECASE,
)


def _workflow(*actions: str) -> Workflow:
    return Workflow(
        cve_id="CVE-2021-41773",
        provider="reference_workflow",
        steps=[
            WorkflowStep(id=f"step-{index}", action=action, detail="detail")
            for index, action in enumerate(actions, 1)
        ],
    )


def test_draft_is_lab_local_non_executed_and_labelled():
    draft = build_poc_draft(
        _workflow("Path traversal probe", "Fingerprint service version"),
        lab_id="cve-2021-41773-apache",
    )

    assert draft["execution_status"] == "NOT_EXECUTED"
    assert draft["lab_id"] == "cve-2021-41773-apache"
    assert "NOT executed" in draft["safety"]
    assert draft["steps"] and all(step["executed"] is False for step in draft["steps"])
    assert all("127.0.0.1" in step["command"] for step in draft["steps"])
    assert all(not BANNED.search(step["command"]) for step in draft["steps"])
    assert draft["not_claimed"]


def test_traversal_action_gets_read_only_passwd_probe():
    step = build_poc_draft(_workflow("Exploit path traversal"))["steps"][0]

    assert "--path-as-is" in step["command"]
    assert "/etc/passwd" in step["command"]
    assert step["risk"] == "READ_ONLY"
    assert not BANNED.search(step["command"])


def test_sql_action_probe_does_not_extract_data():
    step = build_poc_draft(_workflow("Probe SQL injection"))["steps"][0]

    assert "id=%27" in step["command"]
    assert "union" not in step["command"].lower()
    assert step["risk"] == "READ_ONLY"


def test_cve_context_selects_traversal_probe_for_generic_steps():
    draft = build_poc_draft(
        _workflow("Inspect the two lab targets"),
        cve_description="Apache path traversal in 2.4.49 allows reading files.",
    )

    assert "--path-as-is" in draft["steps"][0]["command"]
    assert "/etc/passwd" in draft["steps"][0]["command"]
