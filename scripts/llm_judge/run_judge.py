"""Run one frozen judge case using an API or ingest a manual-agent response."""

from __future__ import annotations

import argparse
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from scripts.llm_judge.build_judge_inputs import (
    EVAL_DIR,
    PROTOCOL_COMMIT,
    PROTOCOL_SHA256,
    REPO_ROOT,
    sha256_bytes,
    verify_frozen_protocol,
    verify_pass_input,
)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)


def _ensure_safe_output(path: Path) -> Path:
    target = path.resolve()
    human = (REPO_ROOT / "reports" / "human-evaluation").resolve()
    if target == human or human in target.parents:
        raise ValueError("Refusing output path inside reports/human-evaluation/")
    return target


def _load_case(pass_id: str, case_id: str) -> dict[str, str]:
    verify_pass_input(pass_id)
    pass_dir = EVAL_DIR / "inputs" / pass_id.replace("llm-judge-", "")
    prompt_file = pass_dir / "prompts.jsonl"
    for line in prompt_file.read_text(encoding="utf-8").splitlines():
        item = json.loads(line)
        if item["case_id"] == case_id:
            return item
    raise KeyError(f"Case ID is not in the frozen input set: {case_id}")


def _write_response(
    pass_id: str, case_id: str, attempt: int, raw: bytes, metadata: dict[str, Any]
) -> Path:
    raw_dir = _ensure_safe_output(EVAL_DIR / "judgments" / pass_id / "raw")
    metadata_dir = _ensure_safe_output(EVAL_DIR / "judgments" / pass_id / "metadata")
    raw_dir.mkdir(parents=True, exist_ok=True)
    metadata_dir.mkdir(parents=True, exist_ok=True)
    raw_path = raw_dir / f"{case_id}.attempt-{attempt}.txt"
    raw_path.write_bytes(raw)
    metadata["raw_sha256"] = sha256_bytes(raw)
    metadata["raw_file"] = str(raw_path.relative_to(REPO_ROOT)).replace("\\", "/")
    metadata_path = metadata_dir / f"{case_id}.attempt-{attempt}.json"
    metadata_path.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return raw_path
    parsed_dir = _ensure_safe_output(EVAL_DIR / "judgments" / pass_id / "parsed")
    parsed_dir.mkdir(parents=True, exist_ok=True)
    (parsed_dir / f"{case_id}.attempt-{attempt}.json").write_text(
        json.dumps(parsed, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return raw_path


def manual_agent(pass_id: str, case_id: str, response_file: Path, attempt: int) -> Path:
    verify_frozen_protocol()
    pass_number = pass_id.rsplit("-", 1)[-1]
    if pass_id != f"llm-judge-pass-{pass_number}" or pass_number not in {"1", "2", "3"}:
        raise ValueError("Invalid judge pass ID")
    _load_case(pass_id, case_id)
    if attempt not in (1, 2):
        raise ValueError("Only attempt 1 or the one permitted retry (2) is allowed")
    raw = response_file.read_bytes()
    if attempt == 2:
        first = EVAL_DIR / "judgments" / pass_id / "raw" / f"{case_id}.attempt-1.txt"
        if not first.is_file():
            raise ValueError("Retry requires a preserved first raw response")
        try:
            json.loads(first.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            pass
        else:
            raise ValueError("Retry is allowed only after malformed JSON")
    metadata = {
        "pass_id": pass_id,
        "case_id": case_id,
        "attempt": attempt,
        "mode": "manual-agent",
        "protocol_commit": PROTOCOL_COMMIT,
        "protocol_sha256": PROTOCOL_SHA256,
        "captured_at_utc": datetime.now(UTC).isoformat(),
        "model_identifier": "GPT-6 family (runtime-reported); exact version unknown",
        "sampling_settings": "unknown/not exposed",
    }
    return _write_response(pass_id, case_id, attempt, raw, metadata)


def api_judge(pass_id: str, case_id: str, attempt: int) -> Path:
    verify_frozen_protocol()
    item = _load_case(pass_id, case_id)
    api_url = os.environ.get("LLM_JUDGE_API_URL", "")
    api_key = os.environ.get("LLM_JUDGE_API_KEY", "")
    model = os.environ.get("LLM_JUDGE_MODEL", "")
    if not api_url or not api_key or not model:
        raise RuntimeError("Set LLM_JUDGE_API_URL, LLM_JUDGE_API_KEY, and LLM_JUDGE_MODEL")
    parsed_url = urllib.parse.urlparse(api_url)
    if parsed_url.scheme != "https" or not parsed_url.hostname:
        raise ValueError("Configured API URL must be an HTTPS URL")
    pass_number = int(pass_id.rsplit("-", 1)[-1])
    if pass_number == 1:
        temperature = 0.0
    else:
        try:
            temperature = float(os.environ["LLM_JUDGE_LOWEST_NONZERO_TEMPERATURE"])
        except (KeyError, ValueError) as error:
            raise RuntimeError(
                "Set LLM_JUDGE_LOWEST_NONZERO_TEMPERATURE to the API's lowest supported non-zero value"
            ) from error
        if temperature <= 0:
            raise ValueError("Passes 2-3 require a non-zero temperature")
    request_body = json.dumps(
        {
            "model": model,
            "temperature": temperature,
            "messages": [{"role": "user", "content": item["prompt"]}],
        }
    ).encode("utf-8")
    request = urllib.request.Request(
        api_url,
        data=request_body,
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        method="POST",
    )
    started = time.monotonic()
    opener = urllib.request.build_opener(NoRedirect, urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=120) as response:
        raw = response.read()
        returned_model = response.headers.get("x-model-id") or model
        status_code = response.status
    api_raw_dir = _ensure_safe_output(EVAL_DIR / "judgments" / pass_id / "api-raw")
    api_raw_dir.mkdir(parents=True, exist_ok=True)
    api_raw_path = api_raw_dir / f"{case_id}.attempt-{attempt}.txt"
    api_raw_path.write_bytes(raw)
    metadata = {
        "pass_id": pass_id,
        "case_id": case_id,
        "attempt": attempt,
        "mode": "api",
        "protocol_commit": PROTOCOL_COMMIT,
        "protocol_sha256": PROTOCOL_SHA256,
        "captured_at_utc": datetime.now(UTC).isoformat(),
        "model_identifier": returned_model,
        "configured_model": model,
        "configured_api_host": parsed_url.hostname,
        "temperature": temperature,
        "api_raw_sha256": sha256_bytes(raw),
        "api_raw_file": str(api_raw_path.relative_to(REPO_ROOT)).replace("\\", "/"),
        "http_status": status_code,
        "elapsed_seconds": round(time.monotonic() - started, 3),
    }
    # Preserve provider's full raw response above; keep extracted judgment text separate.
    try:
        envelope = json.loads(raw.decode("utf-8"))
        judgment_text = envelope["choices"][0]["message"]["content"]
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, IndexError, TypeError) as error:
        raise ValueError(
            f"API response did not contain OpenAI-compatible message content; raw saved at {api_raw_path}"
        ) from error
    returned_model = envelope.get("model") if isinstance(envelope, dict) else None
    if returned_model:
        metadata["model_identifier"] = returned_model
    return _write_response(pass_id, case_id, attempt, judgment_text.encode("utf-8"), metadata)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("api", "manual-agent"), required=True)
    parser.add_argument("--pass-id", required=True)
    parser.add_argument("--case-id", required=True)
    parser.add_argument("--attempt", type=int, default=1)
    parser.add_argument("--response-file", type=Path)
    args = parser.parse_args()
    if args.mode == "manual-agent":
        if args.response_file is None:
            parser.error("--response-file is required for manual-agent mode")
        output = manual_agent(args.pass_id, args.case_id, args.response_file, args.attempt)
    else:
        output = api_judge(args.pass_id, args.case_id, args.attempt)
    print(str(output.relative_to(REPO_ROOT)).replace("\\", "/"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
