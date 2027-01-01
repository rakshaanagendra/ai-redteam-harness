"""
Provider-agnostic model access with budget accounting.

  provider = anthropic (ChatAnthropic) | groq (ChatGroq) | mock
  Each job (role) has its own model, see settings.model_name(role).
  Before a call: stop if the run's budget is used up, and pause to stay under Groq's limits.
  After a call : usage -> engine.usage, event -> engine.telemetry.

Roles: "target" (assistant under test), "judge", "patcher", "fixer".
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage

from config import settings
from engine.budget import budget
from engine.telemetry import telemetry
from engine.usage import AILimitError, LLMError, block, end_call, estimate_tokens, start_call, wait_for_turn

MAX_TRIES = 3
LONGEST_WAIT = 65.0  # seconds; a longer wait means a daily limit, so stop instead
# How long a gpt-oss model thinks before it answers. Simple jobs need little; writing a fix needs more.
REASONING_EFFORT = {"target": "low", "judge": "low"}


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


def get_chat_model(role: str, model: str, max_tokens: int = 1024, temperature: float = 0.0):
    # max_retries=0: chat_completion does the retrying, so that every try is counted
    p = provider()
    if p == "anthropic":
        from langchain_anthropic import ChatAnthropic

        return ChatAnthropic(model=model, max_tokens=max_tokens, timeout=180, max_retries=0)
    if p == "groq":
        from langchain_groq import ChatGroq

        extra = {"reasoning_effort": REASONING_EFFORT.get(role, "medium")} if "gpt-oss" in model else {}
        return ChatGroq(model=model, temperature=temperature, max_tokens=max_tokens, timeout=60, max_retries=0, **extra)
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


def _error_code(exc: Exception) -> str:
    """The provider's own name for the error, such as invalid_api_key."""
    body = getattr(exc, "body", None)
    error = body.get("error", body) if isinstance(body, dict) else None
    return str(error.get("code") or error.get("type") or "")[:60] if isinstance(error, dict) else ""


def _short_reason(exc: Exception) -> str:
    """Code and name only. The full message can quote what the AI wrote, and that could hold the secret."""
    status = getattr(exc, "status_code", None)
    return " ".join(x for x in (f"error {status}" if status else type(exc).__name__, _error_code(exc)) if x)


def _seconds_to_wait(exc: Exception, attempt: int) -> float | None:
    """How long to wait before trying again, or None if trying again cannot help."""
    status = getattr(exc, "status_code", None)
    if status == 429:  # too many calls: the provider says how long to wait
        headers = getattr(getattr(exc, "response", None), "headers", None) or {}
        try:
            return float(headers.get("retry-after"))
        except (TypeError, ValueError):
            return 20.0
    if _error_code(exc) == "tool_use_failed":  # the AI tried to use a tool it does not have; often fine the next time
        return 1.0
    if (status is not None and status >= 500) or any(w in type(exc).__name__ for w in ("Connection", "Timeout")):
        return 2.0 * attempt
    return None


def chat_completion(role: str, system: str, user: str, max_tokens: int = 1024, history: list[BaseMessage] | None = None) -> LLMResult:
    """One counted AI answer. In mock mode returns a fixed stub (0 tokens)."""
    if is_mock():
        return LLMResult(text=f"[mock:{role}] no model configured", model="mock")
    model = settings.model_name(role)
    msgs: list[BaseMessage] = [SystemMessage(content=system), *(history or []), HumanMessage(content=user)]
    temperature = 0.0
    prompt_guess = sum(estimate_tokens(str(m.content)) for m in msgs)

    for attempt in range(1, MAX_TRIES + 1):
        reason = budget.exceeded()
        if reason:
            raise AILimitError(reason)
        ceiling = budget.max_tokens_for_call(max_tokens)
        wait_for_turn(model, prompt_guess + ceiling)
        call_id = start_call(role, model, prompt_guess + ceiling)
        t0 = time.perf_counter()
        try:
            out: AIMessage = get_chat_model(role, model, max_tokens=ceiling, temperature=temperature).invoke(msgs)
        except Exception as exc:  # noqa: BLE001 - surfaced with the provider's exception type
            end_call(call_id, 0, 0)
            short = _short_reason(exc)
            telemetry.emit("llm_error", role=role, model=model, reason=short, attempt=attempt)
            wait = _seconds_to_wait(exc, attempt)
            if getattr(exc, "status_code", None) == 429 and wait > LONGEST_WAIT:
                block(model, wait)
                raise AILimitError(f"{model} is used up for now; the provider says to wait {wait / 60:.0f} minutes") from exc
            if wait is None or attempt == MAX_TRIES:
                failed = LLMError(f"{type(exc).__name__}: {exc}")
                failed.short_reason = short
                raise failed from exc
            if _error_code(exc) == "tool_use_failed":
                temperature = 0.7  # at 0 the AI tends to repeat itself, mistake included; this allows a different answer
            telemetry.emit("waiting", seconds=round(wait), model=model)
            time.sleep(wait)
            continue
        latency = (time.perf_counter() - t0) * 1000
        in_tok, out_tok = _usage(out)
        end_call(call_id, in_tok, out_tok)
        telemetry.emit("llm_call", role=role, model=model, input_tokens=in_tok, output_tokens=out_tok,
                       cost_usd=round(budget.cost(model, in_tok, out_tok), 6), latency_ms=round(latency, 1))
        return LLMResult(text=_text(out), model=model, input_tokens=in_tok, output_tokens=out_tok, latency_ms=latency, raw=out)
    raise LLMError("no tries left")  # not reachable; keeps the return type honest
