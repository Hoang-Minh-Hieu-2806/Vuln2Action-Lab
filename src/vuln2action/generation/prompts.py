"""Prompt/context rendering kept separate from provider implementations."""

from vuln2action.domain import RetrievedContext


def build_context_summary(contexts: list[RetrievedContext]) -> str:
    return "\n".join(f"[{item.source}] {item.text}" for item in contexts)
