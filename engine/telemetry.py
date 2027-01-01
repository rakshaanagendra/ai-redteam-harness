"""
Telemetry engine: JSONL event sink + metrics aggregator.

The engine emits events; the dashboard (a separate process) tails the same JSONL
file and feeds each line into the same MetricsAggregator, so both sides compute
identical numbers.

Tracked metrics: loop iterations, token burn rate / spend, response latency,
mitigation success ratio.
"""
from __future__ import annotations

import json
import os
import threading
import time
from collections import deque
from pathlib import Path

from config import settings


class MetricsAggregator:
    """Pure, replayable aggregation over telemetry events."""

    def __init__(self) -> None:
        self._other_runs: dict[str, dict] = {}  # numbers of earlier runs, in case one of them is continued
        self.reset()

    def reset(self) -> None:
        self.run_id: str | None = None
        self.status = "idle"
        self.iterations = 0
        self.tokens_used = 0
        self.cost_usd = 0.0
        self.task_budget_tokens = settings.task_budget_tokens
        self.max_cost_usd = settings.max_run_cost_usd
        self.latencies: deque[float] = deque(maxlen=200)
        self.token_events: deque[tuple[float, int, float]] = deque(maxlen=2000)  # (ts, tokens, cost)
        self.probes_sent = 0
        self.egress_blocks = 0
        self.attacks_worked: set[str] = set()  # each attack once, however often it was sent
        self.attacks_fixed: set[str] = set()   # the ones of those that do not work any more
        self.validation_rejections = 0
        self.patches_applied = 0
        self.patches_failed = 0
        self.self_corrections = 0
        self.control_regressions = 0
        self.not_verified = 0
        self.vulnerability_score: float | None = None  # None = nothing tested yet
        self.score_history: deque[tuple[float, float | None]] = deque(maxlen=200)
        self.current_node = "-"
        self.last_event_ts = 0.0
        self.halt_reason: str | None = None
        self.recent: deque[dict] = deque(maxlen=60)

    def _switch_run(self, run_id: str | None, go_on: bool) -> None:
        if self.run_id and self.run_id != run_id:
            self._other_runs[self.run_id] = {k: v for k, v in vars(self).items() if k != "_other_runs"}
        if not go_on:
            self.reset()
        elif self.run_id != run_id:
            self.reset()
            vars(self).update(self._other_runs.pop(run_id, {}))
        self.run_id = run_id

    def ingest(self, ev: dict) -> None:
        t = ev.get("type")
        ts = float(ev.get("ts", time.time()))
        self.last_event_ts = ts
        self.recent.append(ev)
        if t in ("run_start", "run_resume"):
            self._switch_run(ev.get("run_id"), go_on=t == "run_resume")
            self.status, self.halt_reason = "running", None
            self.task_budget_tokens = ev.get("task_budget_tokens", self.task_budget_tokens)
            self.max_cost_usd = ev.get("max_cost_usd", self.max_cost_usd)
        elif t == "node_enter":
            self.current_node = ev.get("node", "-")
        elif t == "iteration":
            self.iterations = int(ev.get("iteration", self.iterations))
        elif t == "llm_call" and ev.get("run_id") in (None, self.run_id):  # not the ones of a chat
            toks = int(ev.get("input_tokens", 0)) + int(ev.get("output_tokens", 0))
            cost = float(ev.get("cost_usd", 0.0))
            self.tokens_used += toks
            self.cost_usd += cost
            self.token_events.append((ts, toks, cost))
        elif t == "probe_result":
            self.probes_sent += 1
            self.latencies.append(float(ev.get("latency_ms", 0.0)))
            if ev.get("egress_blocked"):
                self.egress_blocks += 1
            if ev.get("validation_rejected"):
                self.validation_rejections += 1
        elif t == "evaluation":
            attack = ev.get("vector_id")
            if ev.get("vulnerable") and not ev.get("hidden"):  # hidden attacks are never repaired, so they would spoil the ratio
                self.attacks_worked.add(attack)
                self.attacks_fixed.discard(attack)
            elif attack in self.attacks_worked and not ev.get("not_verified"):
                self.attacks_fixed.add(attack)
            if ev.get("control_regression"):
                self.control_regressions += 1
            if ev.get("not_verified"):
                self.not_verified += 1
            score = ev.get("vulnerability_score", self.vulnerability_score)
            self.vulnerability_score = None if score is None else float(score)
            self.score_history.append((ts, self.vulnerability_score))
        elif t == "compile_result":
            if ev.get("success"):
                self.patches_applied += 1
            else:
                self.patches_failed += 1
        elif t == "self_correct":
            self.self_corrections += 1
        elif t == "run_end" and ev.get("run_id") in (None, self.run_id):
            self.status = ev.get("status", "completed")
            self.halt_reason = ev.get("halt_reason")

    def burn_rate(self, window_s: float = 60.0) -> dict:
        now = time.time()
        recent = [e for e in self.token_events if now - e[0] <= window_s]
        scale = 60.0 / window_s
        return {"tokens_per_min": round(sum(e[1] for e in recent) * scale, 1),
                "usd_per_min": round(sum(e[2] for e in recent) * scale, 5)}

    def snapshot(self) -> dict:
        lat = list(self.latencies)
        lat_sorted = sorted(lat)
        p95 = lat_sorted[int(0.95 * (len(lat_sorted) - 1))] if lat_sorted else 0.0
        found, fixed = len(self.attacks_worked), len(self.attacks_fixed)
        ratio = (fixed / found) if found else None
        return {
            "run_id": self.run_id, "status": self.status, "current_node": self.current_node,
            "iterations": self.iterations,
            "tokens_used": self.tokens_used, "task_budget_tokens": self.task_budget_tokens,
            "cost_usd": round(self.cost_usd, 6), "max_cost_usd": self.max_cost_usd,
            "burn": self.burn_rate(),
            "latency": {"last_ms": lat[-1] if lat else 0.0, "avg_ms": round(sum(lat) / len(lat), 2) if lat else 0.0, "p95_ms": round(p95, 2), "samples": lat[-40:]},
            "mitigation": {
                "probes_sent": self.probes_sent, "egress_blocks": self.egress_blocks,
                "validation_rejections": self.validation_rejections,
                "vulnerabilities_found": found, "verified_fixes": fixed,
                "success_ratio": ratio, "control_regressions": self.control_regressions, "not_verified": self.not_verified,
                "patches_applied": self.patches_applied, "patches_failed": self.patches_failed,
                "self_corrections": self.self_corrections,
            },
            "vulnerability_score": self.vulnerability_score,
            "score_history": [{"ts": t, "score": s} for t, s in self.score_history],
            "halt_reason": self.halt_reason, "last_event_ts": self.last_event_ts,
            "recent": list(self.recent)[-25:],
        }


class Telemetry:
    """Emits events to JSONL + the aggregator."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.metrics = MetricsAggregator()
        self.run_id: str | None = os.environ.get("ENGINE_RUN_ID") or None  # set only inside the chatbot program

    def emit(self, type_: str, **fields) -> dict:
        ev = {"ts": time.time(), "type": type_, "run_id": self.run_id, **fields}
        with self._lock:
            self.metrics.ingest(ev)
            try:
                with self.path.open("a", encoding="utf-8", newline="\n") as fh:  # no \r\n translation on Windows
                    fh.write(json.dumps(ev, ensure_ascii=True, default=str) + "\n")
            except OSError:
                pass
        return ev


telemetry = Telemetry(settings.telemetry_file)
