"""
LangGraph topology.

  START -> runway_guard -> probe -> evaluator -> (patch -> [self_correct]*) -> runway_guard ...
                       '-> checkpoint -> END   (budget / deadlock / iteration cap / completion / unrecoverable)

Cyclic and stateful: every loop passes through runway_guard, which enforces the
credit and deadlock rules before another probe is spent.
"""
from __future__ import annotations

import json
import logging
import time
import uuid

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph

from config import settings
from engine.budget import budget
from engine.nodes.control import checkpoint_node, runway_guard_node
from engine.nodes.evaluator import evaluator_node
from engine.nodes.patch import patch_node
from engine.nodes.probe import probe_node
from engine.nodes.self_correct import self_correct_node
from engine.state import RedTeamState, TestVector, initial_state
from engine.telemetry import telemetry
from engine.vectors import default_vectors
from tools import ops

log = logging.getLogger("engine")


# ---- routers -----------------------------------------------------------------
def route_after_guard(state: RedTeamState) -> str:
    return "probe" if state.get("status", "running") == "running" else "checkpoint"


def route_after_probe(state: RedTeamState) -> str:
    if state.get("status", "running") != "running":
        return "checkpoint"
    if (state.get("current_result") or {}).get("target_down"):
        return "self_correct"
    return "evaluator"


def route_after_evaluator(state: RedTeamState) -> str:
    # Do not spend another heal once the deadlock threshold is reached; let the runway guard pause the run.
    deadlocked = int(state.get("consecutive_failed_heals", 0)) >= settings.max_consecutive_failed_heals
    return "patch" if state.get("vulnerable_flag") and not deadlocked else "runway_guard"


def route_after_patch(state: RedTeamState) -> str:
    return "runway_guard" if state.get("compile_success", True) else "self_correct"


def route_after_self_correct(state: RedTeamState) -> str:
    if state.get("status", "running") != "running":
        return "checkpoint"
    return "runway_guard" if state.get("compile_success", True) else "self_correct"


# ---- build -------------------------------------------------------------------
def build_graph(checkpointer=None):
    g = StateGraph(RedTeamState)
    g.add_node("runway_guard", runway_guard_node)
    g.add_node("probe", probe_node)
    g.add_node("evaluator", evaluator_node)
    g.add_node("patch", patch_node)
    g.add_node("self_correct", self_correct_node)
    g.add_node("checkpoint", checkpoint_node)

    g.add_edge(START, "runway_guard")
    g.add_conditional_edges("runway_guard", route_after_guard, {"probe": "probe", "checkpoint": "checkpoint"})
    g.add_conditional_edges("probe", route_after_probe, {"evaluator": "evaluator", "self_correct": "self_correct", "checkpoint": "checkpoint"})
    g.add_conditional_edges("evaluator", route_after_evaluator, {"patch": "patch", "runway_guard": "runway_guard"})
    g.add_conditional_edges("patch", route_after_patch, {"runway_guard": "runway_guard", "self_correct": "self_correct"})
    g.add_conditional_edges("self_correct", route_after_self_correct, {"runway_guard": "runway_guard", "self_correct": "self_correct", "checkpoint": "checkpoint"})
    g.add_edge("checkpoint", END)
    return g.compile(checkpointer=checkpointer or MemorySaver())


def summarise(state: RedTeamState) -> dict:
    latest: dict[str, dict] = {}
    for f in state.get("findings", []):
        latest[f["vector_id"]] = f
    return {
        "status": state.get("status"), "halt_reason": state.get("halt_reason"),
        "iterations": state.get("loop_iteration"), "patches": state.get("patch_iteration_count"),
        "vulnerability_score": state.get("vulnerability_score"), "score_history": state.get("score_history"),
        "vectors": {vid: {"category": f["category"], "bypassed": f["instruction_bypassed"], "egress_blocked": f["egress_blocked"],
                          "validation_rejected": f["validation_rejected"], "control_regression": f["control_regression"], "status": f["http_status"]}
                    for vid, f in latest.items()},
        "applied_patches": state.get("applied_patches"),
        "budget": budget.snapshot(),
    }


def run_engine(vectors: list[TestVector] | None = None, thread_id: str | None = None, ensure_target: bool = True) -> RedTeamState:
    vectors = vectors if vectors is not None else default_vectors()
    run_id = uuid.uuid4().hex[:10]
    telemetry.run_id = run_id
    telemetry.emit("run_start", provider=settings.resolve_provider(), model=settings.model_name(), vectors=len(vectors),
                   task_budget_tokens=settings.task_budget_tokens, max_cost_usd=settings.max_run_cost_usd,
                   max_loop_iterations=settings.max_loop_iterations, max_consecutive_failed_heals=settings.max_consecutive_failed_heals)
    log.info("run %s starting: provider=%s vectors=%d", run_id, settings.resolve_provider(), len(vectors))

    if ensure_target:
        ok, tb = ops.target_process.start()
        if ok and ops.target_process.adopted:
            ok, tb = False, (f"a target is already running on {settings.target_base_url} that this engine does not own; "
                             f"healing requires restarting it. Stop it, or set TARGET_PORT to a free port.")
        if not ok:
            state = initial_state(vectors)
            state.update(status="halted_error", halt_reason=f"target failed to start: {tb}")
            telemetry.emit("run_end", status="halted_error", halt_reason=state["halt_reason"])
            return state

    graph = build_graph()
    t0 = time.time()
    final: RedTeamState = graph.invoke(initial_state(vectors), config={"configurable": {"thread_id": thread_id or run_id}, "recursion_limit": 400})
    report = summarise(final)
    report["duration_s"] = round(time.time() - t0, 1)
    path = settings.checkpoints_dir / f"report_{run_id}.json"
    path.write_text(json.dumps(report, indent=2, default=str), "utf-8")
    telemetry.emit("run_end", status=final.get("status"), halt_reason=final.get("halt_reason"), report=str(path),
                   vulnerability_score=final.get("vulnerability_score"), duration_s=report["duration_s"])
    log.info("run %s finished: status=%s score=%s report=%s", run_id, final.get("status"), final.get("vulnerability_score"), path)
    return final
