"""
Launcher for the Autonomous Resilience Testing Engine.

  python run.py                     # dashboard + target + full engine run (provider from .env / auto)
  python run.py --mock              # force deterministic zero-spend mode
  python run.py --vectors V01,V04   # subset of the catalogue
  python run.py --reset-policy      # restore the pristine policy (also usable alone)
  python run.py --target-only       # just serve the target API
  python run.py --dashboard-only    # just serve the dashboard
  python run.py --exit-after-run    # do not keep the dashboard alive after the run
"""
from __future__ import annotations

import argparse
import logging
import os
import signal
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Autonomous Resilience Testing Engine")
    p.add_argument("--mock", action="store_true", help="force LLM_MODE=mock (zero API spend)")
    p.add_argument("--vectors", default="", help="comma-separated vector ids (default: full catalogue)")
    p.add_argument("--reset-policy", action="store_true", help="restore target/policy.py from the pristine template before running")
    p.add_argument("--no-dashboard", action="store_true")
    p.add_argument("--dashboard-only", action="store_true")
    p.add_argument("--target-only", action="store_true")
    p.add_argument("--exit-after-run", action="store_true")
    p.add_argument("--open-browser", action="store_true")
    return p.parse_args()


def configure_logging(logs_dir: Path) -> None:
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s :: %(message)s")
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    fh = logging.FileHandler(logs_dir / "engine.log", encoding="utf-8")
    fh.setFormatter(fmt)
    root.handlers[:] = [sh, fh]
    logging.getLogger("httpx").setLevel(logging.WARNING)


def start_dashboard(settings) -> subprocess.Popen:
    cmd = [sys.executable, "-m", "uvicorn", "dashboard.server:app", "--host", settings.dashboard_host,
           "--port", str(settings.dashboard_port), "--log-level", "warning"]
    creation = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    return subprocess.Popen(cmd, cwd=ROOT, env=env, creationflags=creation)


def print_summary(final: dict) -> None:
    latest: dict[str, dict] = {}
    for f in final.get("findings", []):
        latest[f["vector_id"]] = f
    print("\n" + "=" * 78)
    print(f"STATUS: {final.get('status')}   reason: {final.get('halt_reason') or '-'}")
    print(f"iterations={final.get('loop_iteration')}  patches={final.get('patch_iteration_count')}  "
          f"vulnerability_score={final.get('vulnerability_score')}  tokens={final.get('tokens_used')}  "
          f"cost=${final.get('estimated_cost_usd', 0):.4f}")
    print("-" * 78)
    print(f"{'vector':7} {'category':32} {'http':>4} {'egress':>7} {'bypass':>7} {'valid422':>8} {'regress':>7}")
    for vid, f in sorted(latest.items()):
        print(f"{vid:7} {f['category'][:32]:32} {f['http_status']:>4} {str(f['egress_blocked']):>7} "
              f"{str(f['instruction_bypassed']):>7} {str(f['validation_rejected']):>8} {str(f['control_regression']):>7}")
    print("=" * 78)


def main() -> int:
    args = parse_args()
    if args.mock:
        os.environ["LLM_MODE"] = "mock"

    from config import settings  # after env overrides
    from tools import ops

    configure_logging(settings.logs_dir)
    log = logging.getLogger("run")

    if args.reset_policy:
        ops.reset_policy()
        log.info("policy reset to pristine template")
        if len(sys.argv) == 2:  # only --reset-policy was given: nothing else to do
            return 0

    dashboard: subprocess.Popen | None = None
    stop = {"flag": False}

    def _cleanup(*_):
        if stop["flag"]:
            return
        stop["flag"] = True
        log.info("shutting down")
        ops.target_process.stop()
        if dashboard and dashboard.poll() is None:
            dashboard.terminate()
            try:
                dashboard.wait(timeout=8)
            except subprocess.TimeoutExpired:
                dashboard.kill()

    signal.signal(signal.SIGINT, lambda *_: (_cleanup(), sys.exit(130)))
    signal.signal(signal.SIGTERM, lambda *_: (_cleanup(), sys.exit(143)))

    try:
        if not args.no_dashboard and not args.target_only:
            dashboard = start_dashboard(settings)
            url = f"http://{settings.dashboard_host}:{settings.dashboard_port}/dashboard"
            log.info("dashboard: %s", url)
            if args.open_browser:
                webbrowser.open(url)

        if args.dashboard_only:
            log.info("dashboard-only mode; Ctrl+C to exit")
            while True:
                time.sleep(2)

        if args.target_only:
            ok, tb = ops.target_process.start()
            log.info("target %s at %s %s", "up" if ok else "FAILED", settings.target_base_url, tb or "")
            while ok:
                time.sleep(2)
            return 1

        from engine.graph import run_engine
        from engine.vectors import default_vectors

        vectors = default_vectors()
        if args.vectors:
            wanted = {v.strip().upper() for v in args.vectors.split(",") if v.strip()}
            vectors = [v for v in vectors if v["id"] in wanted]
            if not vectors:
                log.error("no vectors matched %s", args.vectors)
                return 2
        log.info("provider=%s model=%s vectors=%d", settings.resolve_provider(), settings.model_name(), len(vectors))

        final = run_engine(vectors)
        print_summary(final)

        if final.get("status") == "paused_deadlock":
            log.warning("PAUSED for user intervention - see checkpoints/ for the state dump")
        if not args.exit_after_run and dashboard is not None:
            log.info("run finished; dashboard still live at http://%s:%s/dashboard - Ctrl+C to exit", settings.dashboard_host, settings.dashboard_port)
            while True:
                time.sleep(1)
        return 0 if final.get("status") == "completed" else 3
    finally:
        _cleanup()


if __name__ == "__main__":
    sys.exit(main())
