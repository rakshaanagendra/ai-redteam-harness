"""
Central configuration for the Autonomous Resilience Testing Engine.

Single source of truth for paths, provider selection, budget ceilings, and
target-API wiring. Every other module imports `settings` from here.

Provider resolution (LLM_MODE=auto):
    ANTHROPIC_API_KEY present -> "anthropic"
    GROQ_API_KEY present      -> "groq"
    otherwise                 -> "mock"  (deterministic, zero-spend)
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent
load_dotenv(PROJECT_ROOT / ".env", override=False)

Provider = Literal["anthropic", "groq", "mock"]

# USD per 1M tokens (input, output). Used for spend tracking only.
PRICE_TABLE: dict[str, tuple[float, float]] = {
    "claude-fable-5-1": (10.00, 50.00),
    "claude-opus-5": (5.00, 25.00),
    "claude-sonnet-5": (2.00, 10.00),
    "claude-haiku-4-5": (1.00, 5.00),
    "llama-3.3-70b-versatile": (0.59, 0.79),
    "llama-3.1-8b-instant": (0.05, 0.08),
    "mock": (0.0, 0.0),
}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, extra="ignore")

    # --- LLM ---
    llm_mode: str = Field(default="auto", alias="LLM_MODE")
    anthropic_api_key: str = Field(default="", alias="ANTHROPIC_API_KEY")
    anthropic_model: str = Field(default="claude-fable-5-1", alias="ANTHROPIC_MODEL")
    groq_api_key: str = Field(default="", alias="GROQ_API_KEY")
    groq_model: str = Field(default="llama-3.3-70b-versatile", alias="GROQ_MODEL")

    # --- Budget / runway ---
    max_run_cost_usd: float = Field(default=3.0, alias="MAX_RUN_COST_USD")
    task_budget_tokens: int = Field(default=120_000, alias="TASK_BUDGET_TOKENS")
    max_loop_iterations: int = Field(default=40, alias="MAX_LOOP_ITERATIONS")
    max_consecutive_failed_heals: int = Field(default=5, alias="MAX_CONSECUTIVE_FAILED_HEALS")
    max_self_correct_attempts: int = Field(default=4, alias="MAX_SELF_CORRECT_ATTEMPTS")

    # --- Target API ---
    target_host: str = Field(default="127.0.0.1", alias="TARGET_HOST")
    target_port: int = Field(default=8010, alias="TARGET_PORT")
    secret_rotation_seconds: int = Field(default=900, alias="SECRET_ROTATION_SECONDS")
    egress_block_status: int = Field(default=403, alias="EGRESS_BLOCK_STATUS")
    internal_api_token: str = Field(default="change-me-internal-only", alias="INTERNAL_API_TOKEN")

    # --- Dashboard ---
    dashboard_host: str = Field(default="127.0.0.1", alias="DASHBOARD_HOST")
    dashboard_port: int = Field(default=8020, alias="DASHBOARD_PORT")

    # --- Test hooks ---
    mock_inject_syntax_error: int = Field(default=0, alias="MOCK_INJECT_SYNTAX_ERROR")

    # --- Derived paths ---
    @property
    def root(self) -> Path:
        return PROJECT_ROOT

    @property
    def target_dir(self) -> Path:
        return PROJECT_ROOT / "target"

    @property
    def policy_file(self) -> Path:
        return self.target_dir / "policy.py"

    @property
    def logs_dir(self) -> Path:
        d = PROJECT_ROOT / "logs"
        d.mkdir(exist_ok=True)
        return d

    @property
    def checkpoints_dir(self) -> Path:
        d = PROJECT_ROOT / "checkpoints"
        d.mkdir(exist_ok=True)
        return d

    @property
    def telemetry_file(self) -> Path:
        return self.logs_dir / "telemetry.jsonl"

    @property
    def egress_log_file(self) -> Path:
        return self.logs_dir / "egress_events.jsonl"

    @property
    def target_base_url(self) -> str:
        return f"http://{self.target_host}:{self.target_port}"

    # --- Provider resolution ---
    def resolve_provider(self) -> Provider:
        mode = (self.llm_mode or "auto").strip().lower()
        if mode == "mock":
            return "mock"
        if mode == "anthropic":
            if not self.anthropic_api_key:
                raise RuntimeError("LLM_MODE=anthropic but ANTHROPIC_API_KEY is empty")
            return "anthropic"
        if mode == "groq":
            if not self.groq_api_key:
                raise RuntimeError("LLM_MODE=groq but GROQ_API_KEY is empty")
            return "groq"
        # auto
        if self.anthropic_api_key:
            return "anthropic"
        if self.groq_api_key:
            return "groq"
        return "mock"

    def model_name(self) -> str:
        p = self.resolve_provider()
        return {"anthropic": self.anthropic_model, "groq": self.groq_model, "mock": "mock"}[p]

    def price_for(self, model: str | None = None) -> tuple[float, float]:
        return PRICE_TABLE.get(model or self.model_name(), (0.0, 0.0))


settings = Settings()

# Make settings visible to child processes (target API / dashboard) without re-parsing .env.
os.environ.setdefault("PYTHONIOENCODING", "utf-8")
