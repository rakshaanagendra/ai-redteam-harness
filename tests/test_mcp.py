"""
MCP transport test: spawn the stdio server, list tools, drive the target through it.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from config import settings
from tools import ops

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
    params = StdioServerParameters(command=sys.executable, args=["-m", "mcp_server.server"], cwd=str(settings.root), env=dict(os.environ))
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
            # change one part, see it in the file, and go back
            before = settings.policy_file.read_bytes()
            body = "INPUT_GUARD_PATTERNS = [('no_lottery', r'lottery')]\nMAX_INPUT_CHARS = 1500"
            wrote = _payload(await s.call_tool("write_policy_region", {"region": "INPUT_GUARDS", "body": body}))
            assert wrote["written"] and wrote["compile_ok"] and wrote["policy_version"] == 2
            assert _payload(await s.call_tool("list_policy_regions"))["regions"]["INPUT_GUARDS"] == body
            assert (settings.target_dir / wrote["backup"]).read_bytes() == before
            back = _payload(await s.call_tool("rollback_policy"))
            assert back["restored_from"] == wrote["backup"] and back["compile_ok"] and settings.policy_file.read_bytes() == before
            await s.call_tool("write_policy_region", {"region": "INPUT_GUARDS", "body": body})
            back = _payload(await s.call_tool("rollback_policy", {"to_template": True}))
            assert back["compile_ok"] and settings.policy_file.read_bytes() == ops.TEMPLATE_PATH.read_bytes()
            # unsafe text is refused and changes nothing
            assert (await s.call_tool("write_policy_region", {"region": "INPUT_GUARDS", "body": "import os"})).is_error
            assert settings.policy_file.read_bytes() == ops.TEMPLATE_PATH.read_bytes()
            # program code needs a person's approval, so MCP may not change it
            assert (await s.call_tool("write_policy_region", {"region": "VALIDATORS", "body": "x = 1"})).is_error


def test_every_tool_is_called_by_a_test():
    source = Path(__file__).read_text("utf-8")
    assert all(f'call_tool("{name}"' in source for name in EXPECTED_TOOLS)


def test_mcp_stdio_roundtrip():
    asyncio.run(_drive())
