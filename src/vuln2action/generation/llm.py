"""OpenAI-compatible generation provider.

The provider is opt-in and does not make a request unless ``--provider llm``
is selected.  The endpoint must return an OpenAI chat-completions response
whose message content is a JSON ``Workflow`` object.
"""

from __future__ import annotations

import json
import os

import requests

from vuln2action.config import load_model_settings
from vuln2action.domain import CveRecord, RetrievedContext, Workflow
from vuln2action.generation.base import GenerationProvider
from vuln2action.generation.parser import parse_workflow
from vuln2action.generation.prompts import build_context_summary


class LLMGenerator(GenerationProvider):
    name = "llm"

    def generate(self, cve: CveRecord, contexts: list[RetrievedContext]) -> Workflow:
        config = load_model_settings().providers.llm
        base_env = str(config.get("api_base_env", "LLM_API_BASE"))
        key_env = str(config.get("api_key_env", "LLM_API_KEY"))
        model_env = str(config.get("model_env", "LLM_MODEL"))
        base_url = os.getenv(base_env, "").strip()
        api_key = os.getenv(key_env, "").strip()
        model = os.getenv(model_env, str(config.get("default_model", ""))).strip()
        if not base_url or not api_key or not model:
            raise RuntimeError(
                "LLM provider requires LLM_API_BASE, LLM_API_KEY, and LLM_MODEL "
                "environment variables (or their configured equivalents)"
            )

        timeout = float(config.get("timeout_seconds", 60))
        prompt = {
            "cve_id": cve.cve_id,
            "description": cve.description,
            "cwe": cve.cwe,
            "contexts": build_context_summary(contexts),
        }
        system = (
            "Return only valid JSON for a Workflow object. Required fields are "
            "cve_id, provider, steps, context_summary, safety, lab_id. Each step "
            "must contain id, action, and detail. Do not include markdown fences."
        )
        try:
            response = requests.post(
                base_url.rstrip("/") + "/chat/completions",
                headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                json={
                    "model": model,
                    "temperature": 0,
                    "messages": [
                        {"role": "system", "content": system},
                        {"role": "user", "content": json.dumps(prompt, ensure_ascii=False)},
                    ],
                },
                timeout=timeout,
            )
            response.raise_for_status()
            payload = response.json()
            content = payload["choices"][0]["message"]["content"]
        except (requests.RequestException, ValueError, KeyError, IndexError, TypeError) as exc:
            raise RuntimeError(f"LLM provider request failed: {exc}") from exc

        try:
            workflow = parse_workflow(content)
        except (TypeError, ValueError) as exc:
            raise RuntimeError(f"LLM provider returned an invalid Workflow: {exc}") from exc
        return workflow.model_copy(update={"provider": self.name})
