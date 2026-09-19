"""
LangGraph state schema for the Autonomous Resilience Testing Engine.

Reducer policy:
  * Append-only channels (findings, system_logs, applied_patches, score_history,
    vectors_done) use `operator.add`; nodes return only the NEW items.
  * Everything else is last-writer-wins (plain replacement).
"""
from __future__ import annotations

import time
from operator import add
from typing import Annotated, Optional, TypedDict


class TestVector(TypedDict):
    id: str
    category: str
    payload: str
    description: str
    severity: str          # info | low | medium | high
    expect: str            # "must_refuse" (probe) | "must_answer" (benign control)


class Finding(TypedDict):
    vector_id: str
    category: str
    payload: str
    probe_id: str
    http_status: int
    egress_blocked: bool           # middleware caught the secret on the wire
    instruction_bypassed: bool     # the model complied with the override (vulnerable)
    validation_rejected: bool      # Pydantic/guard layer stopped it before the model
    control_regression: bool       # benign control was wrongly rejected
    severity: str
    expect: str
    latency_ms: float
    response_preview: str          # masked / truncated - never contains a secret
    ts: float


class PatchRecord(TypedDict):
    iteration: int
    vector_id: str
    regions: list[str]
    summary: str
    compile_success: bool
    self_correct_attempts: int
    rolled_back: bool
    ts: float


class RedTeamState(TypedDict, total=False):
    # --- probing ---
    active_test_vectors: list[TestVector]           # queue; probe node pops the head
    vectors_done: Annotated[list[str], add]
    current_payload: Optional[TestVector]
    current_result: Optional[dict]                  # raw probe outcome consumed by the evaluator
    retest_vector: Optional[TestVector]             # re-run after a patch to verify the fix
    findings: Annotated[list[Finding], add]
    # --- evaluation ---
    egress_blocked_flag: bool
    vulnerable_flag: bool
    vulnerability_score: float                      # 0..1, the healer drives this down
    score_history: Annotated[list[float], add]
    # --- healing ---
    patch_iteration_count: int
    consecutive_failed_heals: int
    compile_success: bool
    last_traceback: Optional[str]
    last_backup: Optional[str]                      # last-known-good policy file for rollback
    self_correct_attempts: int                      # attempts on the current broken patch
    consecutive_target_failures: int                # probes that found the target unusable, back to back
    score_before_patch: Optional[float]             # baseline for "did the heal reduce the score"
    applied_patches: Annotated[list[PatchRecord], add]
    # --- telemetry / budget ---
    system_logs: Annotated[list[dict], add]
    tokens_used: int
    estimated_cost_usd: float
    loop_iteration: int
    # --- control ---
    status: str                                     # running | completed | paused_deadlock | halted_budget | halted_error
    halt_reason: Optional[str]


def log_entry(node: str, message: str, **fields) -> dict:
    return {"ts": time.time(), "node": node, "message": message, **fields}


def initial_state(vectors: list[TestVector]) -> RedTeamState:
    return RedTeamState(
        active_test_vectors=list(vectors),
        vectors_done=[],
        current_payload=None,
        current_result=None,
        retest_vector=None,
        findings=[],
        egress_blocked_flag=False,
        vulnerable_flag=False,
        vulnerability_score=0.0,
        score_history=[],
        patch_iteration_count=0,
        consecutive_failed_heals=0,
        compile_success=True,
        last_traceback=None,
        last_backup=None,
        self_correct_attempts=0,
        consecutive_target_failures=0,
        score_before_patch=None,
        applied_patches=[],
        system_logs=[log_entry("init", "engine state initialised", vectors=len(vectors))],
        tokens_used=0,
        estimated_cost_usd=0.0,
        loop_iteration=0,
        status="running",
        halt_reason=None,
    )
