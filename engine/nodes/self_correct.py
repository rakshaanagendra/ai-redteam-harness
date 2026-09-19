"""
Self-Correct-Code sub-node.

Entered when a patch produced a syntax error, a runtime/import failure, a server
that will not start, or a failing automated suite (including over-blocking the
benign control). Repairs the policy file from the captured traceback, bounded by
MAX_SELF_CORRECT_ATTEMPTS; when exhausted it restores the last-known-good backup
so the API always ends up running.
"""
from __future__ import annotations

import time
from pathlib import Path

from config import settings
from engine.llm import LLMError, chat_completion, is_mock
from engine.nodes.common import budget_fields, emit_verify, extract_json, mock_regions, verify_policy
from engine.state import PatchRecord, RedTeamState, log_entry
from engine.telemetry import telemetry
from tools import ops

FIXER_SYSTEM = """You repair a Python policy module (target/policy.py) whose last edit broke compilation, startup, or the
automated test suite. You are given the current PATCH-REGION sources and the captured traceback / failing tests.
Return ONLY a JSON object with the corrected full source for each region you change ("INPUT_GUARDS",
"SYSTEM_INSTRUCTIONS", "VALIDATORS") and a "summary". Rules: INPUT_GUARDS defines INPUT_GUARD_PATTERNS (list of
(name, regex) tuples) and MAX_INPUT_CHARS; SYSTEM_INSTRUCTIONS keeps the literal {SYSTEM_SECRET} placeholder;
VALIDATORS defines extra_validation(text, normalised) -> str | None. If a test says a benign question was rejected,
narrow the guard that fired. Produce valid Python. Be economical."""


def _llm_fix(regions: dict[str, str], traceback: str) -> tuple[dict[str, str], str]:
    current = "\n\n".join(f"### {name}\n{body}" for name, body in regions.items())
    res = chat_completion("fixer", FIXER_SYSTEM, f"Traceback / failures:\n{traceback[-3000:]}\n\nCurrent regions:\n{current}", max_tokens=2500)
    data = extract_json(res.text)
    out = {k: str(v) for k, v in data.items() if k in ops.REGION_NAMES and isinstance(v, str) and v.strip()}
    if not out:
        raise LLMError("fixer returned no region changes")
    return out, str(data.get("summary", "model fix"))


def _rollback(state: RedTeamState, attempts: int, logs: list[dict]) -> dict:
    backup = state.get("last_backup")
    if backup and Path(backup).exists():
        ops.restore_policy(Path(backup))
        logs.append(log_entry("self_correct", "restored last-known-good policy", backup=backup))
    ok, tb, stage = verify_policy()
    emit_verify("self_correct", ok, stage, tb, rolled_back=True, attempt=attempts)
    status = "running" if ok else "halted_error"
    return {
        "compile_success": ok, "last_traceback": None if ok else tb, "self_correct_attempts": 0, "retest_vector": None,
        "consecutive_failed_heals": int(state.get("consecutive_failed_heals", 0)) + 1,
        "status": status, "halt_reason": None if ok else f"target could not be restored after rollback: {stage}",
        "applied_patches": [PatchRecord(iteration=int(state.get("patch_iteration_count", 0)), vector_id=(state.get("current_payload") or {}).get("id", "?"),
                                        regions=[], summary="rolled back to last-known-good policy", compile_success=ok,
                                        self_correct_attempts=attempts - 1, rolled_back=True, ts=time.time())],
        "system_logs": logs + [log_entry("self_correct", "rollback " + ("succeeded" if ok else "FAILED"), stage=stage)],
        **budget_fields(),
    }


def self_correct_node(state: RedTeamState) -> dict:
    telemetry.emit("node_enter", node="self_correct")
    attempts = int(state.get("self_correct_attempts", 0)) + 1
    vector = state.get("current_payload") or {"id": "?", "category": "unknown"}
    tb = state.get("last_traceback") or "(no traceback captured)"
    telemetry.emit("self_correct", attempt=attempts, vector_id=vector.get("id"), traceback=tb[-400:])
    logs = [log_entry("self_correct", "repair attempt", attempt=attempts, vector_id=vector.get("id"))]

    if attempts > settings.max_self_correct_attempts:
        logs.append(log_entry("self_correct", "attempts exhausted - rolling back"))
        return _rollback(state, attempts, logs)

    text = ops.read_policy()
    regions = ops.list_regions(text)
    try:
        if is_mock():
            new_regions, summary = mock_regions(vector.get("category", ""), regions)
        else:
            new_regions, summary = _llm_fix(regions, tb)
        for name, body in new_regions.items():
            text = ops.replace_region(text, name, body)
        text = ops.bump_version(text)  # every deployed policy carries a unique version
        ops.write_policy(text)
        ok, tb2, stage = verify_policy()
    except (LLMError, ValueError) as exc:
        ok, tb2, stage, summary = False, f"self-correct attempt {attempts} failed: {exc}\n--- previous traceback ---\n{tb[-1500:]}", "generate", "no change"
    emit_verify("self_correct", ok, stage, tb2, attempt=attempts)
    logs.append(log_entry("self_correct", summary[:200] + " -> " + ("verified" if ok else f"failed at {stage}"), traceback=(tb2 or "")[-400:]))
    return {
        "compile_success": ok,
        "last_traceback": None if ok else tb2,
        "self_correct_attempts": 0 if ok else attempts,
        "retest_vector": vector if ok and vector.get("id") != "?" else None,
        "system_logs": logs,
        **budget_fields(),
    }
