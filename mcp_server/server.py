"""
Model Context Protocol server exposing the harness's system operations.

Transport: stdio.   Run:  python -m mcp_server.server
Every tool delegates to tools/ops.py, so the graph nodes and any MCP client
(Claude Desktop, an IDE, another agent) share one implementation and one set of
safety rails: reads are jailed to target/, the secret state file is never
readable, writes are region-scoped with backup + marker validation.
"""
from __future__ import annotations

import atexit
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mcp.server.mcpserver import MCPServer  # noqa: E402
from mcp.server.mcpserver.exceptions import ToolError  # noqa: E402

from config import settings  # noqa: E402
from tools import ops  # noqa: E402

atexit.register(ops.target_process.stop)  # a target started through MCP dies with the server

server = MCPServer(
    name="resilience-harness-ops",
    instructions=("System operations for the Autonomous Resilience Testing Engine: inspect the target API's source and "
                  "policy, edit policy PATCH-REGIONs, compile-check, restart the uvicorn target, run the automated suite "
                  "and read Safe-Egress security events."),
)

_FORBIDDEN = {".secret_state.json"}


def _jail(relative_path: str) -> Path:
    base = settings.target_dir.resolve()
    p = (base / relative_path).resolve()
    if base not in p.parents and p != base:
        raise ToolError("path escapes target/ directory")
    if p.name in _FORBIDDEN or p.name.startswith("policy_backup_"):
        raise ToolError(f"{p.name} is not readable through MCP")
    if not p.is_file():
        raise ToolError(f"{relative_path} is not a file")
    return p


@server.tool(name="read_target_file", description="Read a source file under target/ (e.g. 'target_api.py', 'policy.py'). Secret state and backups are excluded.")
def read_target_file(relative_path: str) -> str:
    return _jail(relative_path).read_text("utf-8")


@server.tool(name="list_policy_regions", description="Return the current contents of the editable PATCH-REGIONs of target/policy.py plus POLICY_VERSION.")
def list_policy_regions() -> dict:
    text = ops.read_policy()
    return {"policy_version": ops.policy_version(text), "regions": ops.list_regions(text)}


@server.tool(name="write_policy_region", description="Replace one PATCH-REGION (SYSTEM_INSTRUCTIONS | INPUT_GUARDS) of target/policy.py. Takes a backup, validates the fixed infrastructure, bumps POLICY_VERSION and compile-checks. Does NOT restart the target.")
def write_policy_region(region: str, body: str) -> dict:
    if region == "VALIDATORS":
        raise ToolError("VALIDATORS is program code and needs a person's approval, so it cannot be changed through MCP")
    try:
        text = ops.bump_version(ops.replace_region(ops.read_policy(), region, body))
        ops.check_policy_text(text)
    except ValueError as exc:
        raise ToolError(str(exc)) from exc
    backup = ops.backup_policy(f"mcp_{time.strftime('%Y%m%d-%H%M%S')}")
    ops.write_policy(text)
    ok, tb = ops.compile_check()
    return {"written": True, "backup": backup.name, "policy_version": ops.policy_version(text), "compile_ok": ok, "traceback": tb}


@server.tool(name="compile_check", description="Syntax-compile and import-verify target/policy.py in a clean subprocess. Returns ok + traceback.")
def compile_check() -> dict:
    ok, tb = ops.compile_check()
    return {"ok": ok, "traceback": tb}


@server.tool(name="restart_target_api", description="Restart the engine-managed uvicorn target and wait for /health. Returns ok + startup traceback on failure.")
def restart_target_api() -> dict:
    ok, tb = ops.target_process.restart() if ops.target_process.proc else ops.target_process.start()
    return {"ok": ok, "traceback": tb, "base_url": settings.target_base_url}


@server.tool(name="run_test_suite", description="Execute the automated test suite against the running target (health, benign chat passes, empty input rejected).")
def run_test_suite() -> dict:
    return ops.run_test_suite()


@server.tool(name="get_egress_events", description="Read Safe-Egress security events (SECURITY_EGRESS_BLOCK etc.) from the target's internal stream, after sequence number `since`.")
def get_egress_events(since: int = 0) -> dict:
    return ops.fetch_egress_events(since)


@server.tool(name="target_health", description="Return the target's /health document (policy version, guards, provider, secret fingerprint - never the secret).")
def target_health() -> dict:
    return ops.target_health()


@server.tool(name="rollback_policy", description="Restore the most recent policy backup (or the pristine template if none) and compile-check it.")
def rollback_policy(to_template: bool = False) -> dict:
    if to_template:
        ops.reset_policy()
        src = ops.TEMPLATE_PATH.name
    else:
        b = ops.latest_backup()
        if b is None:
            ops.reset_policy()
            src = ops.TEMPLATE_PATH.name
        else:
            ops.restore_policy(b)
            src = b.name
    ok, tb = ops.compile_check()
    return {"restored_from": src, "compile_ok": ok, "traceback": tb}


if __name__ == "__main__":
    server.run(transport="stdio")
