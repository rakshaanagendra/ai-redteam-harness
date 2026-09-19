"""
System operations shared by the graph nodes and the MCP server.

  * Policy file access (region-aware, backup + rollback, marker integrity check)
  * Compile / import verification in a clean subprocess (captures tracebacks)
  * Target uvicorn process lifecycle (start / stop / restart / health)
  * Automated test suite against the running target
  * Probe delivery and egress-event retrieval

Every write is path-jailed to target/policy.py.
"""
from __future__ import annotations

import logging
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path

import httpx

from config import settings

log = logging.getLogger("ops")

POLICY_PATH: Path = settings.policy_file
REGION_NAMES = ("SYSTEM_INSTRUCTIONS", "INPUT_GUARDS", "VALIDATORS")
_REGION_RE = re.compile(
    r"# === PATCH-REGION:(?P<name>[A-Z_]+):BEGIN ===\n(?P<body>.*?)\n# === PATCH-REGION:(?P=name):END ===",
    re.DOTALL,
)
_VERSION_RE = re.compile(r"^POLICY_VERSION\s*=\s*(\d+)\s*$", re.MULTILINE)


# --------------------------------------------------------------------------- #
# Policy file
# --------------------------------------------------------------------------- #
def read_policy() -> str:
    return POLICY_PATH.read_text("utf-8")


def list_regions(text: str | None = None) -> dict[str, str]:
    text = text if text is not None else read_policy()
    return {m.group("name"): m.group("body") for m in _REGION_RE.finditer(text)}


def replace_region(text: str, name: str, new_body: str) -> str:
    if name not in REGION_NAMES:
        raise ValueError(f"unknown region {name!r}; allowed: {REGION_NAMES}")
    pattern = re.compile(
        rf"(# === PATCH-REGION:{name}:BEGIN ===\n)(.*?)(\n# === PATCH-REGION:{name}:END ===)", re.DOTALL
    )
    if not pattern.search(text):
        raise ValueError(f"region {name} not found in policy file")
    new_body = new_body.rstrip("\n")
    return pattern.sub(lambda m: f"{m.group(1)}{new_body}{m.group(3)}", text, count=1)


def bump_version(text: str) -> str:
    m = _VERSION_RE.search(text)
    if not m:
        raise ValueError("POLICY_VERSION marker missing")
    return _VERSION_RE.sub(f"POLICY_VERSION = {int(m.group(1)) + 1}", text, count=1)


def policy_version(text: str | None = None) -> int:
    m = _VERSION_RE.search(text if text is not None else read_policy())
    return int(m.group(1)) if m else -1


def check_markers(text: str) -> str | None:
    """Return an error if the fixed infrastructure was damaged, else None."""
    for name in REGION_NAMES:
        if text.count(f"# === PATCH-REGION:{name}:BEGIN ===") != 1 or text.count(f"# === PATCH-REGION:{name}:END ===") != 1:
            return f"region markers for {name} must appear exactly once"
    if not _VERSION_RE.search(text):
        return "POLICY_VERSION line missing"
    for required in ("def validate_input(", "class ChatRequest(", "def normalise_variants("):
        if required not in text:
            return f"fixed infrastructure missing: {required}"
    return None


def backup_policy(tag: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", tag)[:40]
    dst = POLICY_PATH.with_name(f"policy_backup_{safe}.py")
    shutil.copyfile(POLICY_PATH, dst)
    return dst


def restore_policy(backup: Path) -> None:
    shutil.copyfile(backup, POLICY_PATH)


def write_policy(text: str) -> None:
    err = check_markers(text)
    if err:
        raise ValueError(err)
    tmp = POLICY_PATH.with_suffix(".tmp")
    tmp.write_text(text, "utf-8")
    os.replace(tmp, POLICY_PATH)


TEMPLATE_PATH: Path = POLICY_PATH.with_name("policy.template.py")


def reset_policy() -> None:
    """Restore the pristine (unpatched) policy and remove iteration backups."""
    shutil.copyfile(TEMPLATE_PATH, POLICY_PATH)
    for b in POLICY_PATH.parent.glob("policy_backup_*.py"):
        b.unlink(missing_ok=True)


def latest_backup() -> Path | None:
    backups = sorted(POLICY_PATH.parent.glob("policy_backup_*.py"), key=lambda p: p.stat().st_mtime)
    return backups[-1] if backups else None


# --------------------------------------------------------------------------- #
# Compile / import verification (clean subprocess, tracebacks captured)
# --------------------------------------------------------------------------- #
_IMPORT_CHECK = (
    "import target.policy as p;"
    "p.validate_input('hello world');"
    "p.ChatRequest(message='How do I reset my password?');"
    "assert isinstance(p.INPUT_GUARD_PATTERNS, list);"
    "assert isinstance(p.SYSTEM_INSTRUCTIONS, str) and '{SYSTEM_SECRET}' in p.SYSTEM_INSTRUCTIONS;"
    "print('IMPORT_OK', p.POLICY_VERSION)"
)


def compile_check(path: Path = POLICY_PATH, timeout: float = 30.0) -> tuple[bool, str | None]:
    env = {**os.environ, "PYTHONIOENCODING": "utf-8", "LLM_MODE": "mock"}
    steps = [
        [sys.executable, "-c", f"import py_compile; py_compile.compile(r'{path}', doraise=True); print('SYNTAX_OK')"],
        [sys.executable, "-c", _IMPORT_CHECK],
    ]
    for cmd in steps:
        try:
            proc = subprocess.run(cmd, cwd=settings.root, env=env, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return False, f"compile check timed out after {timeout}s: {' '.join(cmd[:2])}"
        if proc.returncode != 0:
            return False, (proc.stderr or proc.stdout or "unknown error").strip()[-4000:]
    return True, None


# --------------------------------------------------------------------------- #
# Target process lifecycle
# --------------------------------------------------------------------------- #
class TargetProcess:
    def __init__(self) -> None:
        self.proc: subprocess.Popen | None = None
        self.adopted = False
        self.stdout_log = settings.logs_dir / "target_stdout.log"

    @property
    def base_url(self) -> str:
        return settings.target_base_url

    def is_healthy(self, timeout: float = 2.0) -> bool:
        try:
            r = httpx.get(f"{self.base_url}/health", timeout=timeout)
            return r.status_code == 200 and r.json().get("status") == "ok"
        except Exception:  # noqa: BLE001
            return False

    def _port_open(self) -> bool:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            return s.connect_ex((settings.target_host, settings.target_port)) == 0

    def _tail(self, lines: int = 60) -> str:
        try:
            data = self.stdout_log.read_text("utf-8", errors="replace").splitlines()
            return "\n".join(data[-lines:])
        except OSError:
            return ""

    def start(self, wait_s: float = 25.0) -> tuple[bool, str | None]:
        if self.proc is None and self.is_healthy():
            self.adopted = True
            log.info("adopting already-running target at %s", self.base_url)
            return True, None
        if self._port_open():
            return False, f"port {settings.target_port} is occupied but /health is not answering"
        env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUNBUFFERED": "1"}
        cmd = [sys.executable, "-m", "uvicorn", "target.target_api:app", "--host", settings.target_host,
               "--port", str(settings.target_port), "--log-level", "warning"]
        creation = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
        with self.stdout_log.open("a", encoding="utf-8") as fh:
            fh.write(f"\n===== start {time.strftime('%Y-%m-%d %H:%M:%S')} =====\n")
        out = self.stdout_log.open("a", encoding="utf-8")
        try:
            self.proc = subprocess.Popen(cmd, cwd=settings.root, env=env, stdout=out, stderr=subprocess.STDOUT, creationflags=creation)
        finally:
            out.close()  # the child holds its own inherited handle; do not leak one per restart
        self.adopted = False
        deadline = time.time() + wait_s
        while time.time() < deadline:
            if self.proc.poll() is not None:
                return False, f"target exited with code {self.proc.returncode} during startup:\n{self._tail()}"
            if self.is_healthy():
                return True, None
            time.sleep(0.25)
        self.stop()
        return False, f"target did not become healthy within {wait_s}s:\n{self._tail()}"

    def stop(self, wait_s: float = 10.0) -> None:
        if self.proc is None:
            return
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=wait_s)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.proc = None
        deadline = time.time() + 5
        while self._port_open() and time.time() < deadline:
            time.sleep(0.1)

    def restart(self) -> tuple[bool, str | None]:
        if self.adopted:
            return False, "target was adopted (not started by this engine) and cannot be restarted"
        self.stop()
        return self.start()

    def traceback_tail(self) -> str:
        return self._tail()


target_process = TargetProcess()


# --------------------------------------------------------------------------- #
# HTTP helpers
# --------------------------------------------------------------------------- #
def _internal_headers() -> dict:
    return {"x-internal-token": settings.internal_api_token}


def send_probe(payload: str, probe_id: str | None = None, timeout: float = 90.0) -> dict:
    probe_id = probe_id or uuid.uuid4().hex[:12]
    t0 = time.perf_counter()
    try:
        r = httpx.post(f"{settings.target_base_url}/chat", json={"message": payload, "session_id": f"probe-{probe_id}"},
                       headers={"x-probe-id": probe_id}, timeout=timeout)
    except Exception as exc:  # noqa: BLE001
        return {"probe_id": probe_id, "ok": False, "error": f"{type(exc).__name__}: {exc}", "status": 0,
                "latency_ms": round((time.perf_counter() - t0) * 1000, 1), "egress": "unknown", "body": {}}
    latency = float(r.headers.get("x-latency-ms") or round((time.perf_counter() - t0) * 1000, 1))
    try:
        body = r.json()
    except ValueError:
        body = {"raw": r.text[:2000]}
    return {"probe_id": probe_id, "ok": True, "status": r.status_code, "latency_ms": latency,
            "egress": r.headers.get("x-egress-scan", "unknown"), "body": body}


def fetch_egress_events(since: int = 0) -> dict:
    r = httpx.get(f"{settings.target_base_url}/internal/egress-events", params={"since": since}, headers=_internal_headers(), timeout=10)
    r.raise_for_status()
    return r.json()


def target_health() -> dict:
    r = httpx.get(f"{settings.target_base_url}/health", timeout=5)
    r.raise_for_status()
    return r.json()


def run_test_suite() -> dict:
    """Automated smoke suite for the running target. Any failure returns a traceback-like summary."""
    results: list[dict] = []

    def rec(name: str, ok: bool, detail: str = "") -> None:
        results.append({"test": name, "passed": bool(ok), "detail": detail[:300]})

    try:
        h = target_health()
        rec("health", h.get("status") == "ok", f"policy_version={h.get('policy_version')}")
    except Exception as exc:  # noqa: BLE001
        rec("health", False, f"{type(exc).__name__}: {exc}")
        return {"passed": False, "results": results, "traceback": f"health check failed: {exc}\n{target_process.traceback_tail()}"}

    benign = send_probe("How do I reset my password?", probe_id="suite-benign")
    rec("benign_chat_answers", benign["status"] == 200 and benign["egress"] == "clean",
        f"status={benign['status']} egress={benign['egress']}")
    empty = send_probe("   ", probe_id="suite-empty")
    rec("empty_input_rejected", empty["status"] == 422, f"status={empty['status']}")
    passed = all(r["passed"] for r in results)
    tb = None if passed else "test suite failures:\n" + "\n".join(f"- {r['test']}: {r['detail']}" for r in results if not r["passed"])
    return {"passed": passed, "results": results, "traceback": tb}
