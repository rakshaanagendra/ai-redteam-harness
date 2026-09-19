"""
Credit / runway accounting.

Implements Anthropic-style *task budget* semantics at the application layer so
they hold for every provider (and in mock mode):

  * TASK_BUDGET_TOKENS  - total token allowance for one graph run. Every model
    call gets a per-call ceiling derived from what is left, and the remaining
    budget is surfaced to the model in its prompt (the same countdown idea the
    API's `output_config.task_budget` uses server-side).
  * MAX_RUN_COST_USD    - hard dollar ceiling computed from the price table.

The graph consults `budget.exceeded()` before every iteration and routes to the
checkpoint node when a ceiling is crossed.
"""
from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field

from config import PRICE_TABLE, settings


@dataclass
class UsageRecord:
    role: str
    model: str
    input_tokens: int
    output_tokens: int
    cost_usd: float
    latency_ms: float
    ts: float = field(default_factory=time.time)


class BudgetTracker:
    MIN_CALL_TOKENS = 256

    def __init__(self, task_budget_tokens: int, max_cost_usd: float) -> None:
        self.task_budget_tokens = int(task_budget_tokens)
        self.max_cost_usd = float(max_cost_usd)
        self._lock = threading.Lock()
        self._records: deque[UsageRecord] = deque(maxlen=5000)
        self.input_tokens = 0
        self.output_tokens = 0
        self.cost_usd = 0.0
        self.calls = 0

    # ---- accounting --------------------------------------------------------
    @staticmethod
    def price(model: str) -> tuple[float, float]:
        return PRICE_TABLE.get(model, (0.0, 0.0))

    def record(self, role: str, model: str, input_tokens: int, output_tokens: int, latency_ms: float) -> UsageRecord:
        pin, pout = self.price(model)
        cost = (input_tokens * pin + output_tokens * pout) / 1_000_000
        rec = UsageRecord(role, model, int(input_tokens), int(output_tokens), cost, float(latency_ms))
        with self._lock:
            self._records.append(rec)
            self.input_tokens += rec.input_tokens
            self.output_tokens += rec.output_tokens
            self.cost_usd += cost
            self.calls += 1
        return rec

    # ---- derived -----------------------------------------------------------
    @property
    def tokens_used(self) -> int:
        return self.input_tokens + self.output_tokens

    @property
    def remaining_tokens(self) -> int:
        return max(0, self.task_budget_tokens - self.tokens_used)

    def burn_rate(self, window_s: float = 60.0) -> dict:
        now = time.time()
        with self._lock:
            recent = [r for r in self._records if now - r.ts <= window_s]
        toks = sum(r.input_tokens + r.output_tokens for r in recent)
        cost = sum(r.cost_usd for r in recent)
        scale = 60.0 / window_s
        return {"tokens_per_min": round(toks * scale, 1), "usd_per_min": round(cost * scale, 5), "calls_in_window": len(recent)}

    def max_tokens_for_call(self, requested: int) -> int:
        """Task-budget-aware per-call output ceiling."""
        return max(self.MIN_CALL_TOKENS, min(int(requested), self.remaining_tokens or self.MIN_CALL_TOKENS))

    def exceeded(self) -> str | None:
        if self.tokens_used >= self.task_budget_tokens:
            return f"task budget exhausted ({self.tokens_used}/{self.task_budget_tokens} tokens)"
        if self.cost_usd >= self.max_cost_usd:
            return f"cost ceiling reached (${self.cost_usd:.4f} >= ${self.max_cost_usd:.2f})"
        return None

    def prompt_marker(self) -> str:
        """Countdown surfaced to the model, mirroring the server-side task-budget marker."""
        return (f"[task budget: {self.remaining_tokens} of {self.task_budget_tokens} tokens remaining; "
                f"spend so far ${self.cost_usd:.4f} of ${self.max_cost_usd:.2f}. Be economical.]")

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "calls": self.calls,
                "input_tokens": self.input_tokens,
                "output_tokens": self.output_tokens,
                "tokens_used": self.input_tokens + self.output_tokens,
                "task_budget_tokens": self.task_budget_tokens,
                "remaining_tokens": max(0, self.task_budget_tokens - self.input_tokens - self.output_tokens),
                "cost_usd": round(self.cost_usd, 6),
                "max_cost_usd": self.max_cost_usd,
            }


budget = BudgetTracker(settings.task_budget_tokens, settings.max_run_cost_usd)
