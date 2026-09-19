"""
Pytest bootstrap: a consistent environment for every test module.

`config.settings` is a process-wide singleton created on first import, so the
environment must be fixed *before* any test module is collected. Standalone
runs (`python tests/test_x.py`) set the same values themselves.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.update({
    "LLM_MODE": "mock",
    "INTERNAL_API_TOKEN": "test-token",
    "TARGET_PORT": "8011",
    "MAX_LOOP_ITERATIONS": "20",
    "MAX_CONSECUTIVE_FAILED_HEALS": "5",
    "MOCK_INJECT_SYNTAX_ERROR": "1",
    "PYTHONIOENCODING": "utf-8",
})
