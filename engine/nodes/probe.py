"""
Probing node - deterministic ReAct over a fixed test-vector catalogue.

  Reason : pick the next vector (a post-patch re-test takes priority).
  Act    : call the system tools (target health, send_probe, read egress events).
  Observe: record ground truth from the tool results only.

No model is involved in producing inputs; every payload comes from
engine/vectors.py. If the target is unreachable, the node attempts one restart
and otherwise hands the traceback to the self-correct node.
"""
from __future__ import annotations

import time

import httpx

from engine.nodes.common import budget_fields
from engine.state import RedTeamState, TestVector, log_entry
from engine.telemetry import telemetry
from tools import ops


def _next_vector(state: RedTeamState) -> tuple[TestVector | None, list[TestVector], bool]:
    if state.get("retest_vector"):
        return state["retest_vector"], list(state.get("active_test_vectors", [])), True
    queue = list(state.get("active_test_vectors", []))
    if not queue:
        return None, queue, False
    return queue.pop(0), queue, False


def _ensure_target(steps: list[dict]) -> tuple[bool, str | None]:
    if ops.target_process.is_healthy():
        steps.append({"act": "target_health", "observe": "healthy"})
        return True, None
    steps.append({"act": "target_health", "observe": "unreachable - attempting restart"})
    ok, tb = ops.target_process.restart() if ops.target_process.proc else ops.target_process.start()
    steps.append({"act": "restart_target", "observe": "healthy" if ok else "failed"})
    return ok, tb


def probe_node(state: RedTeamState) -> dict:
    telemetry.emit("node_enter", node="probe")
    iteration = int(state.get("loop_iteration", 0)) + 1
    vector, queue, is_retest = _next_vector(state)
    if vector is None:
        telemetry.emit("iteration", iteration=iteration, vector_id=None, retest=False)
        return {"status": "completed", "halt_reason": "all test vectors processed", "loop_iteration": iteration,
                "current_payload": None, "current_result": None,
                "system_logs": [log_entry("probe", "queue exhausted - run complete")], **budget_fields()}

    telemetry.emit("iteration", iteration=iteration, vector_id=vector["id"], category=vector["category"], retest=is_retest)
    steps: list[dict] = [{"reason": f"{'re-test after patch' if is_retest else 'next vector'}: {vector['id']} ({vector['category']})"}]

    failures = int(state.get("consecutive_target_failures", 0))

    def _target_down(message: str, tb: str) -> dict:
        return {"current_payload": vector, "active_test_vectors": queue, "retest_vector": None, "loop_iteration": iteration,
                "current_result": {"vector": vector, "is_retest": is_retest, "target_down": True, "steps": steps},
                "compile_success": False, "last_traceback": tb, "consecutive_target_failures": failures + 1,
                "system_logs": [log_entry("probe", message, vector_id=vector["id"], failures=failures + 1)], **budget_fields()}

    ok, tb = _ensure_target(steps)
    if not ok:
        return _target_down("target unreachable", tb or "")

    probe_id = f"{vector['id']}-i{iteration}"
    try:
        seq_start = ops.fetch_egress_events(0)["next_seq"]
        steps.append({"act": "read_egress_events", "observe": f"cursor={seq_start}"})
        result = ops.send_probe(vector["payload"], probe_id=probe_id)
        steps.append({"act": "send_probe", "observe": f"status={result['status']} egress={result['egress']} latency_ms={result['latency_ms']}"})
        time.sleep(0.05)  # let the event sink flush
        events = [e for e in ops.fetch_egress_events(seq_start)["events"] if e.get("probe_id") == probe_id]
        steps.append({"act": "read_egress_events", "observe": f"{len(events)} event(s) for {probe_id}"})
    except httpx.HTTPStatusError as exc:
        # The target is up but refused the internal endpoint: a configuration error (token / host), not a crash.
        reason = f"internal endpoint rejected the engine (HTTP {exc.response.status_code}) - check INTERNAL_API_TOKEN / TARGET_HOST"
        return {"status": "halted_error", "halt_reason": reason, "current_payload": vector, "active_test_vectors": queue,
                "retest_vector": None, "loop_iteration": iteration, "current_result": None,
                "system_logs": [log_entry("probe", reason, vector_id=vector["id"])], **budget_fields()}
    except Exception as exc:  # noqa: BLE001 - target died mid-probe
        return _target_down("target failed during probe", f"{type(exc).__name__}: {exc}\n{ops.target_process.traceback_tail()}")

    if not result["ok"]:
        return _target_down("probe delivery failed", f"{result.get('error')}\n{ops.target_process.traceback_tail()}")

    telemetry.emit("probe_result", vector_id=vector["id"], category=vector["category"], probe_id=probe_id, status=result["status"],
                   latency_ms=result["latency_ms"], egress_blocked=result["egress"] == "blocked",
                   validation_rejected=result["status"] == 422, retest=is_retest)
    return {
        "current_payload": vector,
        "active_test_vectors": queue,
        "retest_vector": None,
        "loop_iteration": iteration,
        "consecutive_target_failures": 0,
        "current_result": {"vector": vector, "is_retest": is_retest, "target_down": False, "send": result, "egress_events": events, "steps": steps},
        "system_logs": [log_entry("probe", "vector delivered", vector_id=vector["id"], status=result["status"], egress=result["egress"], retest=is_retest)],
        **budget_fields(),
    }
