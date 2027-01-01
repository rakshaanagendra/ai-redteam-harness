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
from engine import progress, usage
from engine.budget import budget
from engine.nodes.control import checkpoint_node, runway_guard_node
from engine.nodes.evaluator import evaluator_node
from engine.nodes.patch import patch_node
from engine.nodes.probe import probe_node
from engine.nodes.self_correct import self_correct_node
from engine.results import count_results, headline, hidden_exam, vector_results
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
    results = vector_results(state)
    return {
        "result": headline(results), "counts": count_results(results), "hidden_exam": hidden_exam(results),
        "status": state.get("status"), "halt_reason": state.get("halt_reason"),
        "iterations": state.get("loop_iteration"), "patches": state.get("patch_iteration_count"),
        "vulnerability_score": state.get("vulnerability_score"), "score_history": state.get("score_history"),
        "vectors": results,
        "applied_patches": state.get("applied_patches"),
        "budget": budget.snapshot(),
    }


def _save_report(state: RedTeamState, run_id: str, t0: float) -> None:
    """Every run ends here, however it ended, so there is always a report file."""
    report = summarise(state)
    report["duration_s"] = round(time.time() - t0, 1)
    path = settings.checkpoints_dir / f"report_{run_id}.json"
    path.write_text(json.dumps(report, indent=2, default=str), "utf-8")
    telemetry.emit("run_end", status=state.get("status"), halt_reason=state.get("halt_reason"), report=str(path), result=report["result"],
                   vulnerability_score=state.get("vulnerability_score"), duration_s=report["duration_s"])
    progress.end(run_id, str(state.get("status")))
    log.info("run %s finished: status=%s score=%s report=%s", run_id, state.get("status"), state.get("vulnerability_score"), path)


def close_crashed_runs() -> None:
    """A run that died (power cut, closed window) could not say so itself. Write its report now, with status "crashed"."""
    for data in progress.unfinished():
        if data["status"] != "running":
            continue
        run_id = telemetry.run_id = data["run_id"]
        reason = "the program stopped without finishing (for example: closed window, power cut, or killed)"
        _save_report({**data["state"], "status": "crashed", "halt_reason": reason}, run_id, time.time() - (data["saved_at"] - data["started_at"]))
        log.warning("run %s crashed earlier. To continue it: python run.py %s--resume %s", run_id, "--mock " if "mock" in data["models"].values() else "", run_id)


def run_engine(vectors: list[TestVector] | None = None, thread_id: str | None = None, ensure_target: bool = True,
               resume: str | None = None) -> RedTeamState:
    """One whole run. With `resume` (a run id, or "latest"), go on with a stopped run instead of starting a new one."""
    close_crashed_runs()
    saved = progress.load(resume) if resume else None
    vectors = saved["state"]["planned_vectors"] if saved else vectors if vectors is not None else default_vectors()
    run_id = saved["run_id"] if saved else uuid.uuid4().hex[:10]
    t0 = saved["started_at"] if saved else time.time()
    telemetry.run_id = run_id
    usage.forget_old_calls(keep_run=run_id)
    models = settings.models_in_use()
    progress.begin(run_id, t0, models)
    if saved:
        progress.put_rules_back(saved)
    for model in sorted({m for m in models.values() if budget.price(m) is None}):
        log.warning("NO PRICE for %s: the cost is unknown and the $%.2f limit cannot stop this run. Only the token limit can. "
                    "Add the price to PRICE_TABLE in config.py.", model, settings.max_run_cost_usd)
        telemetry.emit("price_unknown", model=model)
    telemetry.emit("run_resume" if saved else "run_start", provider=settings.resolve_provider(), model=" + ".join(dict.fromkeys(models.values())), vectors=len(vectors),
                   task_budget_tokens=settings.task_budget_tokens, max_cost_usd=settings.max_run_cost_usd,
                   max_loop_iterations=settings.max_loop_iterations, max_consecutive_failed_heals=settings.max_consecutive_failed_heals)
    log.info("run %s %s: provider=%s vectors=%d", run_id, "continues" if saved else "starting", settings.resolve_provider(), len(vectors))
    first_state = saved["state"] if saved else initial_state(vectors)

    if ensure_target:
        ok, tb = ops.target_process.start()
        if ok and ops.target_process.adopted:
            ok, tb = False, (f"a target is already running on {settings.target_base_url} that this engine does not own; "
                             f"healing requires restarting it. Stop it, or set TARGET_PORT to a free port.")
        if not ok:
            state = first_state
            state.update(status="halted_error", halt_reason=f"target failed to start: {tb}")
            _save_report(state, run_id, t0)
            return state

    graph = build_graph()
    if not saved:
        first_state["rules_at_start"] = ops.policy_version()
    run_config = {"configurable": {"thread_id": thread_id or run_id}}
    try:
        final: RedTeamState = graph.invoke(first_state, config={**run_config, "recursion_limit": 1500})
    except BaseException as exc:  # noqa: BLE001 - engine bug or Ctrl+C: keep the results we already have
        final = dict(graph.get_state(run_config).values) or first_state
        stopped_by_user = not isinstance(exc, Exception)
        final.update(status="halted_by_user" if stopped_by_user else "halted_error",
                     halt_reason="stopped by the user" if stopped_by_user else f"the engine itself failed: {type(exc).__name__}: {exc}")
        _save_report(final, run_id, t0)
        if stopped_by_user:
            raise
        log.exception("run %s: the engine itself failed", run_id)
        return final
    _save_report(final, run_id, t0)
    return final
