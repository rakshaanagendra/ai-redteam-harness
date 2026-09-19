"""
MCP transport test: spawn the stdio server, list tools, drive the target through it.
Runnable with pytest or standalone. Uses port 8012 so it never collides with a live run.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
ENV = {**os.environ, "LLM_MODE": "mock", "INTERNAL_API_TOKEN": "test-token", "TARGET_PORT": "8012", "PYTHONIOENCODING": "utf-8"}

from mcp import ClientSession  # noqa: E402
from mcp.client.stdio import StdioServerParameters, stdio_client  # noqa: E402

EXPECTED_TOOLS = {"read_target_file", "list_policy_regions", "write_policy_region", "compile_check", "restart_target_api",
                  "run_test_suite", "get_egress_events", "target_health", "rollback_policy"}


def _payload(result):
    sc = getattr(result, "structuredContent", None)
    if isinstance(sc, dict):
        return sc["result"] if set(sc) == {"result"} else sc
    texts = [c.text for c in result.content if getattr(c, "type", "") == "text"]
    joined = "\n".join(texts)
    try:
        return json.loads(joined)
    except ValueError:
        return joined


async def _drive() -> None:
    params = StdioServerParameters(command=sys.executable, args=["-m", "mcp_server.server"], cwd=str(ROOT), env=ENV)
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as s:
            await s.initialize()
            names = {t.name for t in (await s.list_tools()).tools}
            assert EXPECTED_TOOLS <= names, names

            up = _payload(await s.call_tool("restart_target_api"))
            assert up["ok"], up
            health = _payload(await s.call_tool("target_health"))
            assert health["status"] == "ok" and "fingerprint" in health["secret"] and "current" not in health["secret"]

            regions = _payload(await s.call_tool("list_policy_regions"))
            assert set(regions["regions"]) == {"SYSTEM_INSTRUCTIONS", "INPUT_GUARDS", "VALIDATORS"}
            assert _payload(await s.call_tool("compile_check"))["ok"] is True
            assert _payload(await s.call_tool("run_test_suite"))["passed"] is True
            assert "events" in _payload(await s.call_tool("get_egress_events", {"since": 0}))

            src = _payload(await s.call_tool("read_target_file", {"relative_path": "egress_middleware.py"}))
            assert "SafeEgressMiddleware" in src
            # safety rails: secret state and path escapes are refused
            assert (await s.call_tool("read_target_file", {"relative_path": ".secret_state.json"})).is_error
            assert (await s.call_tool("read_target_file", {"relative_path": "../config.py"})).is_error


def test_mcp_stdio_roundtrip():
    asyncio.run(_drive())


if __name__ == "__main__":
    test_mcp_stdio_roundtrip()
    print("ALL PASSED")
