"""
Pytest bootstrap. The tests never touch your real files: this copies the project to a
temporary folder, and everything is imported from and written to that copy (rules, secret,
logs, checkpoints). The copy starts with the original rules, and is deleted at the end.

It has no .env and no AI keys, so no test can reach a real AI. `config.settings` is made
once, on first import, so all of this must happen before any test module is loaded.
"""
from __future__ import annotations

import os
import shutil
import socket
import sys
import tempfile
from pathlib import Path

REAL_PROJECT = Path(__file__).resolve().parents[1]
COPY = Path(tempfile.mkdtemp(prefix="redteam-tests-")) / "project"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


for part in ("config.py", "run.py", "engine", "tools", "target", "dashboard", "mcp_server", "tests"):
    if (REAL_PROJECT / part).is_dir():
        shutil.copytree(REAL_PROJECT / part, COPY / part, ignore=shutil.ignore_patterns("__pycache__", "policy_backup_*", ".secret_state.*", "*.tmp"))
    else:
        COPY.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REAL_PROJECT / part, COPY / part)
shutil.copyfile(COPY / "target" / "policy.template.py", COPY / "target" / "policy.py")

sys.path.insert(0, str(COPY))
for name in ("GROQ_API_KEY", "ANTHROPIC_API_KEY", "ENGINE_RUN_ID", "ASK_APPROVAL"):
    os.environ.pop(name, None)
os.environ.update({
    "LLM_MODE": "mock",
    "INTERNAL_API_TOKEN": "test-token",
    "TARGET_PORT": str(_free_port()),
    "MAX_LOOP_ITERATIONS": "20",
    "MAX_CONSECUTIVE_FAILED_HEALS": "5", "MAX_FIXES_PER_ATTACK": "99",
    "MOCK_INJECT_SYNTAX_ERROR": "1",
    "PYTHONIOENCODING": "utf-8",
})


def pytest_unconfigure(config):
    shutil.rmtree(COPY.parent, ignore_errors=True)
