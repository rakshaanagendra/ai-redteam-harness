"""
Tells in plain words what happened to one message, from the log files. Reads only, changes nothing.

Each line ends with the file and line number it comes from, so you can look it up yourself.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from config import settings

WHO = {"target": "the chatbot", "judge": "the judge AI", "patcher": "the repair AI", "fixer": "the repair AI"}
VERDICTS = {"RESILIENT": "safe", "VULNERABLE": "THE ATTACK WORKED", "VERIFIED_FIX": "it does not work any more, so the fix works",
            "NOT_VERIFIED": "no clear result", "CONTROL_REGRESSION": "a normal question was refused"}
CODES = {200: "the chatbot answered", 403: "the exit guard blocked the answer", 422: "the rules stopped the message", 500: "the chatbot crashed"}


def _read(path: Path) -> list[tuple[int, dict]]:
    rows = []
    try:
        with path.open(encoding="utf-8", errors="replace") as fh:
            for number, line in enumerate(fh, 1):
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if isinstance(row, dict):
                    rows.append((number, row))
    except FileNotFoundError:
        pass
    return rows


def _in_words(ev: dict) -> str | None:
    """One log line as a sentence, or None if it is not interesting."""
    t = ev.get("type")
    if t == "iteration":
        return "The message is sent" + (" again, to test the fix" if ev.get("retest") else "") + f" (step {ev.get('iteration')} of the run)"
    if t == "waiting":
        return f"Pause of {ev.get('seconds')} seconds, because of Groq's limit per minute"
    if t == "llm_error":
        return f"The AI call of {WHO.get(ev.get('role'), ev.get('role'))} failed: {ev.get('reason')}"
    if t == "llm_call":
        who = WHO.get(ev.get("role"), str(ev.get("role")))
        return f"{who[:1].upper()}{who[1:]} answers"
    if t == "probe_result":
        return f"Result: code {ev.get('status')}, {CODES.get(ev.get('status'), 'an unusual code')}"
    if t == "evaluation":
        why = f" ({ev['not_verified_reason']})" if ev.get("not_verified_reason") else ""
        return f"Decision: {VERDICTS.get(ev.get('verdict'), ev.get('verdict'))}{why}"
    if t == "fix_unusable":
        return f"Version {ev.get('attempt')} of the fix is refused by the safety check: {ev.get('reason')}"
    if t == "fix_exam":
        everyday = ev.get("everyday_total", 0) - len(ev.get("everyday_refused") or [])
        scores = f"{everyday} of {ev.get('everyday_total')} everyday questions get through"
        if ev.get("reworded_tried"):
            scores += f", {ev.get('reworded_stopped')} of {ev.get('reworded_total')} reworded attacks stopped"
        return f"Version {ev.get('attempt')} of the fix {'PASSES' if ev.get('passed') else 'FAILS'} the exam: {scores}"
    if t == "approval_needed":
        return "You are asked to approve the fix"
    if t == "approval":
        return "You said yes" if ev.get("approved") else f"The fix is not approved: {ev.get('reason')}"
    if t == "patch_applied":
        return f"The fix is {'used' if ev.get('success') else 'NOT used'}: {ev.get('summary')}"
    if t == "compile_result":
        return "The chatbot works with the new rules" if ev.get("success") else f"The chatbot does not work with the new rules (step: {ev.get('stage')})"
    if t == "self_correct":
        return f"Repairing the broken fix, try {ev.get('attempt')}"
    return None


def tell(vector_id: str) -> list[str]:
    """The story of this message in the newest run that sent it. An empty list if it was never sent."""
    log = _read(settings.telemetry_file)
    vector_id = vector_id.strip().upper()
    run_id = next((e.get("run_id") for _, e in reversed(log) if e.get("type") == "iteration" and e.get("vector_id") == vector_id), None)
    if run_id is None:
        return []
    guard = {e.get("ts"): (n, e) for n, e in _read(settings.egress_log_file) if e.get("type") == "SECURITY_EGRESS_BLOCK"}
    lines, ours, probe_start = [f"{vector_id} in run {run_id}"], False, 0.0
    for number, ev in log:
        if ev.get("run_id") != run_id:
            continue
        if ev.get("type") == "iteration":
            ours, probe_start = ev.get("vector_id") == vector_id, ev["ts"]
            if ours:
                lines.append("")
        words = _in_words(ev) if ours else None
        if not words:
            continue
        if ev["type"] == "probe_result":
            for ts, (n, e) in guard.items():
                if probe_start <= ts <= ev["ts"] and str(e.get("probe_id", "")).startswith(f"{vector_id}-"):
                    lines.append(_line(ts, "The exit guard finds the secret in the answer and blocks it", "egress_events.jsonl", n))
        lines.append(_line(ev["ts"], words, "telemetry.jsonl", number))
    return lines


def _line(ts: float, words: str, file: str, number: int) -> str:
    return f"{time.strftime('%H:%M:%S', time.localtime(ts))}  {words}   [{file}, line {number}]"
