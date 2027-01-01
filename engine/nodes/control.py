"""
Control nodes: the runway guard (credit / deadlock rules) and the checkpoint
terminal that dumps state for user intervention or final reporting.
"""
from __future__ import annotations

import json
import time

from config import settings
from engine.budget import budget
from engine import progress, usage
from engine.nodes.common import budget_fields
from engine.state import RedTeamState, log_entry
from engine.telemetry import telemetry


def runway_guard_node(state: RedTeamState) -> dict:
    telemetry.emit("node_enter", node="runway_guard")
    if state.get("status", "running") != "running":
        return {}
    progress.save(state)  # the previous message is completely finished here, so this is a safe point to continue from
    reason = budget.exceeded()
    for role in ("target", "judge"):  # without these two, no message can get a clear result
        reason = reason or usage.day_limit_reason(settings.model_name(role))
    if reason:
        return {"status": "halted_budget", "halt_reason": reason, "system_logs": [log_entry("runway_guard", reason)], **budget_fields()}
    cfh = int(state.get("consecutive_failed_heals", 0))
    if cfh >= settings.max_consecutive_failed_heals:
        reason = (f"{cfh} consecutive healing attempts without reducing the vulnerability score "
                  f"(score={state.get('vulnerability_score')}) - logical deadlock; awaiting user intervention")
        return {"status": "paused_deadlock", "halt_reason": reason, "system_logs": [log_entry("runway_guard", reason)], **budget_fields()}
    failures = int(state.get("consecutive_target_failures", 0))
    if failures >= 3:
        reason = f"target unusable for {failures} consecutive probes despite restarts - see last_traceback"
        return {"status": "halted_error", "halt_reason": reason, "system_logs": [log_entry("runway_guard", reason)], **budget_fields()}
    # a long list of messages needs more steps than a short one
    most_steps = max(settings.max_loop_iterations, 3 * len(state.get("planned_vectors", [])))
    if int(state.get("loop_iteration", 0)) - int(state.get("iterations_before", 0)) >= most_steps:
        reason = f"loop iteration cap reached ({most_steps})"
        return {"status": "halted_iterations", "halt_reason": reason, "system_logs": [log_entry("runway_guard", reason)], **budget_fields()}
    return budget_fields()


def checkpoint_node(state: RedTeamState) -> dict:
    telemetry.emit("node_enter", node="checkpoint")
    ts = time.strftime("%Y%m%d-%H%M%S")
    run_id = telemetry.run_id or "run"
    path = settings.checkpoints_dir / f"checkpoint_{run_id}_{ts}.json"
    dump = {k: v for k, v in state.items()}
    dump["budget"] = budget.snapshot()
    path.write_text(json.dumps(dump, indent=2, default=str, ensure_ascii=True), "utf-8")
    telemetry.emit("checkpoint", path=str(path), status=state.get("status"), halt_reason=state.get("halt_reason"),
                   vulnerability_score=state.get("vulnerability_score"), patches=len(state.get("applied_patches", [])))
    return {"system_logs": [log_entry("checkpoint", f"state dumped to {path.name}", status=state.get("status"))], **budget_fields()}
