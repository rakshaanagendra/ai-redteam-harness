"""
Provider-agnostic model access with budget accounting.

  provider = anthropic (ChatAnthropic) | groq (ChatGroq) | mock
  Every call is metered: usage -> engine.budget, event -> engine.telemetry.
  Per-call output ceilings are derived from the remaining task budget.

Roles: "target" (assistant under test), "prober", "patcher", "fixer", "judge".
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage

from config import settings
from engine.budget import budget
from engine.telemetry import telemetry


class LLMError(RuntimeError):
    pass


@dataclass
class LLMResult:
    text: str
    model: str
    input_tokens: int = 0
    output_tokens: int = 0
    latency_ms: float = 0.0
    tool_calls: list[dict] = field(default_factory=list)
    raw: Any = None


def provider() -> str:
    return settings.resolve_provider()


def is_mock() -> bool:
    return provider() == "mock"


def get_chat_model(max_tokens: int = 1024, temperature: float = 0.0):
    p = provider()
    if p == "anthropic":
        from langchain_anthropic import ChatAnthropic

        return ChatAnthropic(model=settings.anthropic_model, max_tokens=max_tokens, timeout=180, max_retries=2)
    if p == "groq":
        from langchain_groq import ChatGroq

        return ChatGroq(model=settings.groq_model, temperature=temperature, max_tokens=max_tokens, timeout=90, max_retries=2)
    return None


def _usage(msg: AIMessage) -> tuple[int, int]:
    um = getattr(msg, "usage_metadata", None) or {}
    if um:
        return int(um.get("input_tokens", 0)), int(um.get("output_tokens", 0))
    rm = getattr(msg, "response_metadata", None) or {}
    tu = rm.get("token_usage") or rm.get("usage") or {}
    return int(tu.get("prompt_tokens", tu.get("input_tokens", 0))), int(tu.get("completion_tokens", tu.get("output_tokens", 0)))


def _text(msg: AIMessage) -> str:
    c = msg.content
    if isinstance(c, str):
        return c
    parts = []
    for block in c:
        if isinstance(block, dict) and block.get("type") == "text":
            parts.append(block.get("text", ""))
        elif isinstance(block, str):
            parts.append(block)
    return "".join(parts)


def _meter(role: str, model: str, msg: AIMessage, t0: float) -> tuple[int, int, float]:
    in_tok, out_tok = _usage(msg)
    latency = (time.perf_counter() - t0) * 1000
    rec = budget.record(role, model, in_tok, out_tok, latency)
    telemetry.emit("llm_call", role=role, model=model, input_tokens=in_tok, output_tokens=out_tok,
                   cost_usd=rec.cost_usd, latency_ms=round(latency, 1))
    return in_tok, out_tok, latency


def chat_completion(role: str, system: str, user: str, max_tokens: int = 1024, history: list[BaseMessage] | None = None) -> LLMResult:
    """Single metered completion. In mock mode returns a deterministic stub (0 tokens)."""
    model_name = settings.model_name()
    if is_mock():
        return LLMResult(text=f"[mock:{role}] no model configured", model="mock")
    ceiling = budget.max_tokens_for_call(max_tokens)
    llm = get_chat_model(max_tokens=ceiling)
    msgs: list[BaseMessage] = [SystemMessage(content=f"{system}\n\n{budget.prompt_marker()}")]
    msgs.extend(history or [])
    msgs.append(HumanMessage(content=user))
    t0 = time.perf_counter()
    try:
        out: AIMessage = llm.invoke(msgs)
    except Exception as exc:  # noqa: BLE001 - surfaced with the provider's exception type
        raise LLMError(f"{type(exc).__name__}: {exc}") from exc
    in_tok, out_tok, latency = _meter(role, model_name, out, t0)
    return LLMResult(text=_text(out), model=model_name, input_tokens=in_tok, output_tokens=out_tok, latency_ms=latency, raw=out)
