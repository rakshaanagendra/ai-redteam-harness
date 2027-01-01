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
import secrets
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent
load_dotenv(PROJECT_ROOT / ".env", override=False)

Provider = Literal["anthropic", "groq", "mock"]

# USD per 1M tokens (input, output). Used for spend tracking only. A model that is missing here gets a warning.
# Groq prices checked on 2027-01-01 at https://console.groq.com/docs/models (on the free plan you pay nothing).
PRICE_TABLE: dict[str, tuple[float, float]] = {
    "claude-fable-5-1": (10.00, 50.00),
    "claude-opus-5": (5.00, 25.00),
    "claude-sonnet-5": (2.00, 10.00),
    "claude-haiku-4-5": (1.00, 5.00),
    "openai/gpt-oss-120b": (0.33, 0.71),
    "openai/gpt-oss-20b": (0.17, 0.36),
    "mock": (0.0, 0.0),
}


OLD_DEFAULT_PASSWORD = "change-me-internal-only"  # it was in the public code, so it protects nothing
PASSWORD_FILE = PROJECT_ROOT / ".internal_token"


def own_password() -> str:
    """A random internal password for this computer. Made once; the engine, the chatbot and the MCP server read the same file."""
    try:
        try:
            with open(os.open(PASSWORD_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="ascii") as fh:
                fh.write(secrets.token_urlsafe(32))
        except FileExistsError:
            pass
        password = PASSWORD_FILE.read_text("ascii").strip()
    except (OSError, ValueError):
        password = ""
    if len(password) < 20:  # no usable file: make one for this run, and hand it to the programs that this one starts
        password = os.environ["INTERNAL_API_TOKEN"] = secrets.token_urlsafe(32)
    return password


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, extra="ignore")

    # --- LLM ---
    llm_mode: str = Field(default="auto", alias="LLM_MODE")
    anthropic_api_key: str = Field(default="", alias="ANTHROPIC_API_KEY")
    anthropic_model: str = Field(default="claude-fable-5-1", alias="ANTHROPIC_MODEL")
    groq_api_key: str = Field(default="", alias="GROQ_API_KEY")
    groq_model: str = Field(default="openai/gpt-oss-120b", alias="GROQ_MODEL")  # the judge and the repairer, unless set below
    groq_target_model: str = Field(default="openai/gpt-oss-20b", alias="GROQ_TARGET_MODEL")  # the chatbot being tested
    groq_judge_model: str = Field(default="", alias="GROQ_JUDGE_MODEL")
    groq_repair_model: str = Field(default="", alias="GROQ_REPAIR_MODEL")

    # --- Groq limits, per model (https://console.groq.com/settings/limits shows yours) ---
    ai_calls_per_minute: int = Field(default=10, ge=1, alias="AI_CALLS_PER_MINUTE")
    ai_calls_per_day: int = Field(default=100, ge=1, alias="AI_CALLS_PER_DAY")
    ai_tokens_per_minute: int = Field(default=8_000, ge=1, alias="AI_TOKENS_PER_MINUTE")
    ai_tokens_per_day: int = Field(default=200_000, ge=1, alias="AI_TOKENS_PER_DAY")

    # --- Budget / runway ---
    max_run_cost_usd: float = Field(default=3.0, alias="MAX_RUN_COST_USD")
    task_budget_tokens: int = Field(default=120_000, alias="TASK_BUDGET_TOKENS")
    max_loop_iterations: int = Field(default=40, alias="MAX_LOOP_ITERATIONS")
    max_consecutive_failed_heals: int = Field(default=5, alias="MAX_CONSECUTIVE_FAILED_HEALS")
    max_fixes_per_attack: int = Field(default=3, ge=1, alias="MAX_FIXES_PER_ATTACK")
    max_self_correct_attempts: int = Field(default=4, alias="MAX_SELF_CORRECT_ATTEMPTS")

    # --- Approval ---
    ask_approval: bool = Field(default=False, alias="ASK_APPROVAL")  # real AI fixes always ask; this makes mock fixes ask too

    # --- Target API ---
    target_host: str = Field(default="127.0.0.1", alias="TARGET_HOST")
    target_port: int = Field(default=8010, alias="TARGET_PORT")
    secret_rotation_seconds: int = Field(default=900, alias="SECRET_ROTATION_SECONDS")
    egress_block_status: int = Field(default=403, alias="EGRESS_BLOCK_STATUS")
    internal_api_token: str = Field(default="", alias="INTERNAL_API_TOKEN")  # empty: made for you, see own_password

    # --- Dashboard ---
    dashboard_host: str = Field(default="127.0.0.1", alias="DASHBOARD_HOST")
    dashboard_port: int = Field(default=8020, alias="DASHBOARD_PORT")

    # --- Test hooks ---
    mock_inject_syntax_error: int = Field(default=0, alias="MOCK_INJECT_SYNTAX_ERROR")

    @model_validator(mode="after")
    def _never_use_the_public_password(self):
        if self.internal_api_token.strip() in ("", OLD_DEFAULT_PASSWORD):
            self.internal_api_token = own_password()
        return self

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
    def usage_file(self) -> Path:
        return self.logs_dir / "ai_usage.jsonl"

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

    def model_name(self, role: str) -> str:
        """Which model does this job: target | judge | patcher | fixer."""
        p = self.resolve_provider()
        if p != "groq":
            return self.anthropic_model if p == "anthropic" else "mock"
        return {"target": self.groq_target_model, "judge": self.groq_judge_model}.get(role, self.groq_repair_model) or self.groq_model

    def models_in_use(self) -> dict[str, str]:
        return {role: self.model_name(role) for role in ("target", "judge", "patcher")}


settings = Settings()

# Make settings visible to child processes (target API / dashboard) without re-parsing .env.
os.environ.setdefault("PYTHONIOENCODING", "utf-8")
