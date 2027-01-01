"""
One shared list of every AI call, kept in logs/ai_usage.jsonl.

The chatbot runs as its own program, so it and the engine cannot see each other's
counts. Both write here instead. This list is used to:
  * add up ALL the tokens of a run (engine/budget.py), and
  * pause before a call that would pass the AI provider's limits.

Each call writes one line when it starts (with a guess of its tokens) and one when
it ends (with the real number). No message text is ever stored.
"""
from __future__ import annotations

import json
import logging
import os
import time
import uuid

from config import settings
from engine.telemetry import telemetry

log = logging.getLogger("usage")

MINUTE = 61.0  # one second extra, in case the clocks differ slightly
DAY = 24 * 3600.0


class LLMError(RuntimeError):
    """An AI call failed. `short_reason` is safe to log: it never holds text written by the AI."""

    short_reason = ""


class AILimitError(LLMError):
    """An AI call was not made, or was refused, because a limit is used up."""


def estimate_tokens(text: str) -> int:
    return len(text) // 3 + 20  # about 4 letters per token in English; 3 keeps the guess on the high side


def _write(row: dict) -> None:
    try:
        with settings.usage_file.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(row) + "\n")
    except OSError as exc:  # uncounted calls would switch every limit off, so do not make the call
        raise LLMError(f"cannot write {settings.usage_file.name}, so AI use cannot be counted: {exc}") from exc


def read_rows() -> list[dict]:
    """One row per call, oldest first. The end line of a call updates its start line."""
    rows: dict[str, dict] = {}
    try:
        lines = settings.usage_file.read_text("utf-8").splitlines()
    except FileNotFoundError:
        return []
    for line in lines:
        try:
            row = json.loads(line)
            rows[row["id"]] = {**rows.get(row["id"], {}), **row}
        except (ValueError, KeyError, TypeError):
            continue  # a half-written line from a crash
    return sorted((r for r in rows.values() if "ts" in r), key=lambda r: r["ts"])


def start_call(role: str, model: str, tokens_guess: int) -> str:
    call_id = uuid.uuid4().hex[:12]
    _write({"id": call_id, "ts": time.time(), "run_id": telemetry.run_id or "manual", "role": role, "model": model,
            "input": tokens_guess, "output": 0})
    return call_id


def end_call(call_id: str, input_tokens: int, output_tokens: int) -> None:
    _write({"id": call_id, "input": int(input_tokens), "output": int(output_tokens)})


def block(model: str, seconds: float) -> None:
    """The provider itself said this model is used up (another project may share the same key)."""
    _write({"id": uuid.uuid4().hex[:12], "ts": time.time(), "model": model, "blocked_until": time.time() + seconds})


def forget_old_calls(keep_run: str | None = None) -> None:
    """Keep two days, so the file stays small. A continued run keeps all its calls, or its token limit would start at 0 again."""
    rows = read_rows()
    keep = [r for r in rows if r["ts"] > time.time() - 2 * DAY or (keep_run and r.get("run_id") == keep_run)]
    if len(keep) < len(rows):
        tmp = settings.usage_file.with_suffix(".tmp")
        tmp.write_text("".join(json.dumps(r) + "\n" for r in keep), "utf-8", newline="\n")
        os.replace(tmp, settings.usage_file)


def _calls(rows: list[dict], model: str, window: float) -> list[dict]:
    since = time.time() - window
    return [r for r in rows if r.get("model") == model and "role" in r and r["ts"] > since]


def _tokens(rows: list[dict]) -> int:
    return sum(r["input"] + r["output"] for r in rows)


def _hours(seconds: float) -> str:
    return f"{max(1, round(seconds / 60))} minutes" if seconds < 5400 else f"{seconds / 3600:.0f} hours"


def calls_today(model: str) -> int:
    return len(_calls(read_rows(), model, DAY))


def day_limit_reason(model: str) -> str | None:
    """Why this model cannot be used any more today, or None."""
    if settings.resolve_provider() != "groq":
        return None
    rows = read_rows()
    now = time.time()
    blocked = max((r["blocked_until"] for r in rows if r.get("model") == model and "blocked_until" in r), default=0)
    if blocked > now:
        return f"Groq says {model} is used up; try again in about {_hours(blocked - now)}"
    today = _calls(rows, model, DAY)
    if today and (len(today) >= settings.ai_calls_per_day or _tokens(today) >= settings.ai_tokens_per_day):
        return f"the daily Groq limit for {model} is used up; the first calls free up in about {_hours(today[0]['ts'] + DAY - now)}"
    return None


def wait_for_turn(model: str, tokens_needed: int) -> float:
    """Pause until one more call fits in the per-minute limits. Returns the seconds waited."""
    if settings.resolve_provider() != "groq":
        return 0.0
    waited = 0.0
    while True:
        reason = day_limit_reason(model)
        if reason:
            raise AILimitError(reason)
        recent = _calls(read_rows(), model, MINUTE)
        if not recent or (len(recent) < settings.ai_calls_per_minute and _tokens(recent) + tokens_needed <= settings.ai_tokens_per_minute):
            return waited
        pause = max(0.2, recent[0]["ts"] + MINUTE - time.time())
        log.info("waiting %.0f seconds to stay under Groq's per-minute limit for %s", pause, model)
        telemetry.emit("waiting", seconds=round(pause), model=model)
        time.sleep(pause)
        waited += pause
