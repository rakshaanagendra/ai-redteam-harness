"""
Credit / runway accounting for one run.

  * TASK_BUDGET_TOKENS  - total tokens one run may use, counting EVERY AI call,
    including the ones made by the chatbot under test.
  * MAX_RUN_COST_USD    - dollar ceiling, computed from the price table. It cannot
    work for a model without a price, so that is reported and never shown as $0.

The totals come from the shared list in engine/usage.py. They are checked before
every AI call (engine/llm.py) and before every message (the runway guard).
"""
from __future__ import annotations

from config import PRICE_TABLE, settings
from engine import usage
from engine.telemetry import telemetry


class BudgetTracker:
    MIN_CALL_TOKENS = 256

    def __init__(self, task_budget_tokens: int, max_cost_usd: float) -> None:
        self.task_budget_tokens = int(task_budget_tokens)
        self.max_cost_usd = float(max_cost_usd)

    @staticmethod
    def price(model: str) -> tuple[float, float] | None:
        """USD per 1M (input, output) tokens, or None if we do not know it."""
        return PRICE_TABLE.get(model)

    def cost(self, model: str, input_tokens: int, output_tokens: int) -> float:
        pin, pout = self.price(model) or (0.0, 0.0)
        return (input_tokens * pin + output_tokens * pout) / 1_000_000

    def _rows(self) -> list[dict]:
        run_id = telemetry.run_id or "manual"
        return [r for r in usage.read_rows() if r.get("run_id") == run_id]

    @property
    def tokens_used(self) -> int:
        return sum(r["input"] + r["output"] for r in self._rows())

    @property
    def cost_usd(self) -> float:
        return sum(self.cost(r["model"], r["input"], r["output"]) for r in self._rows())

    def max_tokens_for_call(self, requested: int) -> int:
        """Longest answer this call may have, given what is left."""
        return max(self.MIN_CALL_TOKENS, min(int(requested), self.task_budget_tokens - self.tokens_used))

    def exceeded(self) -> str | None:
        tokens, cost = self.tokens_used, self.cost_usd
        if tokens >= self.task_budget_tokens:
            return f"task budget exhausted ({tokens}/{self.task_budget_tokens} tokens)"
        if cost >= self.max_cost_usd:
            return f"cost ceiling reached (${cost:.4f} >= ${self.max_cost_usd:.2f})"
        return None

    def snapshot(self) -> dict:
        rows = self._rows()
        by_role: dict[str, dict] = {}
        for r in rows:
            entry = by_role.setdefault(r["role"], {"model": r["model"], "calls": 0, "tokens": 0})
            entry["calls"] += 1
            entry["tokens"] += r["input"] + r["output"]
        tokens = sum(r["input"] + r["output"] for r in rows)
        return {
            "calls": len(rows), "input_tokens": sum(r["input"] for r in rows), "output_tokens": sum(r["output"] for r in rows),
            "tokens_used": tokens, "by_role": by_role,
            "task_budget_tokens": self.task_budget_tokens, "remaining_tokens": max(0, self.task_budget_tokens - tokens),
            "cost_usd": round(self.cost_usd, 6), "max_cost_usd": self.max_cost_usd,
            "models_without_price": sorted({r["model"] for r in rows if self.price(r["model"]) is None}),
        }


budget = BudgetTracker(settings.task_budget_tokens, settings.max_run_cost_usd)
