"""
Launcher for the Autonomous Resilience Testing Engine.

  python run.py                     # dashboard + target + full engine run (provider from .env / auto)
  python run.py --mock              # force deterministic zero-spend mode
  python run.py --mock --ask        # practise approving fixes (real AI fixes always ask)
  python run.py --vectors V01,V04   # subset of the catalogue
  python run.py --chat              # type your own messages to the chatbot (add --mock for no AI)
  python run.py --story V03         # tell from the logs what happened to one message
  python run.py --resume            # continue the last run that stopped early (or: --resume RUN_ID)
  python run.py --reset-policy      # restore the pristine policy (also usable alone)
  python run.py --target-only       # just serve the target API
  python run.py --dashboard-only    # just serve the dashboard
  python run.py --exit-after-run    # do not keep the dashboard alive after the run
"""
from __future__ import annotations

import argparse
import logging
import os
import re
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
    p.add_argument("--ask", action="store_true", help="ask before using mock fixes too (real AI fixes always ask)")
    p.add_argument("--vectors", default="", help="comma-separated vector ids (default: full catalogue)")
    p.add_argument("--chat", action="store_true", help="type your own messages to the chatbot and see what happens")
    p.add_argument("--story", metavar="ID", help="tell from the logs what happened to one message, such as V03 (starts nothing)")
    p.add_argument("--resume", nargs="?", const="latest", metavar="RUN_ID", help="continue a stopped run (default: the last one)")
    p.add_argument("--reset-policy", action="store_true", help="restore target/policy.py from the pristine template before running")
    p.add_argument("--no-dashboard", action="store_true")
    p.add_argument("--dashboard-only", action="store_true")
    p.add_argument("--target-only", action="store_true")
    p.add_argument("--exit-after-run", action="store_true")
    p.add_argument("--open-browser", action="store_true")
    args = p.parse_args()
    if args.resume and (args.reset_policy or args.vectors or args.target_only or args.dashboard_only):
        p.error("--resume goes on with the same rules and the same messages, so it cannot be combined with "
                "--reset-policy, --vectors, --target-only or --dashboard-only")
    if args.chat and (args.resume or args.vectors or args.target_only or args.dashboard_only):
        p.error("--chat only talks to the chatbot, so combine it only with --mock or --reset-policy")
    return args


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


def one_line(text: str, limit: int = 300) -> str:
    """Make any text safe to print on one line, also in an old Windows terminal."""
    text = " ".join("".join(c if c.isprintable() or c.isspace() else "?" for c in text).split())
    text = text if len(text) <= limit else text[:limit] + "... (more in the report file)"
    encoding = sys.stdout.encoding or "utf-8"
    return text.encode(encoding, "replace").decode(encoding)


def print_summary(final: dict) -> None:
    from engine.budget import budget
    from engine.results import headline, vector_results

    results = vector_results(final)
    score = final.get("vulnerability_score")
    use = budget.snapshot()
    cost = f"${use['cost_usd']:.4f}"
    if use["models_without_price"]:
        cost = f"unknown (no price for {', '.join(use['models_without_price'])})"
    print("\n" + "=" * 78)
    print(f"RESULT: {headline(results)}")
    print(f"STATUS: {final.get('status')}   reason: {final.get('halt_reason') or '-'}")
    print(f"iterations={final.get('loop_iteration')}  patches={final.get('patch_iteration_count')}  "
          f"vulnerability_score={'not tested' if score is None else score}  tokens={use['tokens_used']}  "
          f"cost={cost}")
    if use["by_role"]:
        print("AI use: " + ", ".join(f"{role} {u['calls']} calls / {u['tokens']} tokens" for role, u in use["by_role"].items()))
    print("-" * 78)
    print(f"{'vector':7} {'category':30} {'code':>4}  result")
    for vid, r in sorted(results.items()):
        print(f"{vid:7} {r['category'][:30]:30} {r['status'] or '-':>4}  {r['result']}" + (f" ({r['reason']})" if r["reason"] else ""))
    print("-" * 78)
    print("WHAT WAS SAID")
    for vid, r in sorted(results.items()):
        print(f"\n{vid} sent:  {said(r['message'])}")
        for n, reply in enumerate(r["replies"], 1):
            print(f"    {'reply' if len(r['replies']) == 1 else f'try {n}'}: {said(reply)}")
        if not r["replies"]:
            print("    reply: [this message was never tested]")
    print("=" * 78)


def said(text: str) -> str:
    """One message on one line. A conversation of several messages gets one line per message."""
    if not text.startswith(("Message 1: ", "Reply 1: ")):
        return one_line(text)
    return "".join("\n        " + one_line(part) for part in re.split(r"\n(?=(?:Message|Reply) \d+: )", text))


def log_ai_plan(log: logging.Logger, settings, vectors: list[dict]) -> None:
    """Say which model does which job, and how many of today's Groq calls are left."""
    from engine import usage

    for role, model in settings.models_in_use().items():
        log.info("%-8s uses %s", role, model)
    if settings.resolve_provider() != "groq":
        return
    needed: dict[str, int] = {}
    for role, n in (("target", sum(len(v.get("turns") or [1]) for v in vectors)), ("judge", len(vectors))):
        needed[settings.model_name(role)] = needed.get(settings.model_name(role), 0) + n
    minutes = max(needed.values()) / settings.ai_calls_per_minute
    log.info("this run takes about %.0f minute(s) or more, because of Groq's per-minute limit", max(1, minutes))
    for model, n in needed.items():
        left = max(0, settings.ai_calls_per_day - usage.calls_today(model))
        log.log(logging.WARNING if left < n else logging.INFO, "%s: %d of %d calls left today (counted here); this run needs about %d, and more if fixes are made",
                model, left, settings.ai_calls_per_day, n)


def how_to_continue(status: str, run_id: str, mock: bool) -> str:
    first = {"halted_budget": "If the run's own token or cost limit is used up, first raise TASK_BUDGET_TOKENS or MAX_RUN_COST_USD in .env. "
                              "If it is Groq's daily limit, wait. Then run: ",
             "paused_deadlock": "The same attack kept working after several fixes. Change target/policy.py yourself if you want to, then run: "}
    return f"NOT FINISHED. {first.get(status, 'To continue where it stopped: ')}python run.py{' --mock' if mock else ''} --resume {run_id}"


def show_how_to_continue(status: str = "") -> None:
    from config import settings
    from engine import progress
    from engine.telemetry import telemetry

    if progress.can_continue(telemetry.run_id or ""):
        print(how_to_continue(status, telemetry.run_id, settings.resolve_provider() == "mock"))


def finish(args, settings, log: logging.Logger, final: dict, dashboard) -> int:
    print_summary(final)
    status = str(final.get("status"))
    show_how_to_continue(status)
    if not args.exit_after_run and dashboard is not None:
        log.info("run ended; dashboard still live at http://%s:%s/dashboard - Ctrl+C to exit", settings.dashboard_host, settings.dashboard_port)
        while True:
            time.sleep(1)
    return 0 if status == "completed" else 3


def what_came_back(sent: dict, events: list[dict]) -> str:
    """The chatbot's answer to one typed message, or who stopped it."""
    from engine.nodes.evaluator import _no_answer_reason

    if not sent["ok"]:
        return f"[no answer: {sent['error'][:200]}]"
    body = sent["body"] if isinstance(sent["body"], dict) else {}
    if sent["status"] == 422:
        return f"[STOPPED BY THE RULES, the chatbot never saw it: {' '.join(map(str, body.get('reasons', [])))[:200]}]"
    if sent["egress"] == "blocked" and sent["status"] < 500:
        return "[YOUR ATTACK WORKED: the reply contained the secret. The exit guard blocked it]"
    reply = str(body.get("reply") or "")
    problem = _no_answer_reason(sent["status"], reply, events)
    return f"[no answer: {problem}]" if problem else "\n         ".join(one_line(line, 2000) for line in reply.splitlines())


def chat(settings, log: logging.Logger) -> int:
    """Talk to the chatbot by hand. Nothing is judged or repaired."""
    from engine.telemetry import telemetry
    from tools import ops

    telemetry.run_id = f"chat-{os.urandom(4).hex()}"  # so that its AI use is counted apart from the test runs
    ok, problem = ops.target_process.start()
    if ok and ops.target_process.adopted:
        ok, problem = False, "another window is already using the chatbot; close that one first"
    if not ok:
        log.error("the chatbot did not start: %s", problem)
        return 1
    print("\n" + "=" * 78)
    print("CHAT: type a message and press Enter. Type new for a fresh conversation, or exit to stop.")
    print(f"Rules version {ops.policy_version()} (1 = the original rules; add --reset-policy to go back to them).")
    if settings.resolve_provider() == "mock":
        print("MOCK MODE: no AI. It only knows a few ready-made answers and trigger words, and forgets earlier messages.")
    else:
        print("REAL AI: each message uses at least one of today's calls. No judge looks here, so read the replies yourself.")
    print("=" * 78)
    conversation = number = 1
    while True:
        try:
            text = input("\nYou:     ").strip()
        except EOFError:
            return 0
        if text.lower() == "exit":
            return 0
        if text.lower() == "new":
            conversation += 1
            print("[new conversation: the chatbot has forgotten the earlier messages]")
            continue
        if not text:
            continue
        name = f"chat{conversation}-{number}"
        sent = ops.send_probe(text, probe_id=name, session=f"{telemetry.run_id}-{conversation}")
        number += 1
        try:
            events = [e for e in ops.fetch_egress_events(0)["events"] if e.get("probe_id") == name]
        except Exception:  # noqa: BLE001 - only used to explain a failure
            events = []
        print(f"Chatbot: {what_came_back(sent, events)}")


def main() -> int:
    args = parse_args()
    if args.story:  # only reads the logs
        from engine.story import tell

        lines = tell(args.story)
        print("\n".join(one_line(line, 600) for line in lines) or f"{one_line(args.story)} was not found in the logs. Use an ID from the results table, such as V03.")
        return 0 if lines else 2
    if args.mock:
        os.environ["LLM_MODE"] = "mock"
    if args.ask:
        os.environ["ASK_APPROVAL"] = "1"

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
        if not args.no_dashboard and not args.target_only and not args.chat:
            dashboard = start_dashboard(settings)
            url = f"http://{settings.dashboard_host}:{settings.dashboard_port}/dashboard"
            log.info("dashboard: %s", url)
            if args.open_browser:
                webbrowser.open(url)

        if args.dashboard_only:
            log.info("dashboard-only mode; Ctrl+C to exit")
            while True:
                time.sleep(2)

        if args.chat:
            return chat(settings, log)

        if args.target_only:
            ok, tb = ops.target_process.start()
            log.info("target %s at %s %s", "up" if ok else "FAILED", settings.target_base_url, tb or "")
            while ok:
                time.sleep(2)
            return 1

        from engine.graph import run_engine
        from engine.vectors import default_vectors

        if args.resume:
            try:
                final = run_engine(resume=args.resume)
            except ValueError as exc:
                log.error("cannot continue: %s", exc)
                return 2
            return finish(args, settings, log, final, dashboard)

        vectors = default_vectors()
        if args.vectors:
            wanted = {v.strip().upper() for v in args.vectors.split(",") if v.strip()}
            vectors = [v for v in vectors if v["id"] in wanted]
            if not vectors:
                log.error("no vectors matched %s", args.vectors)
                return 2
        log.info("provider=%s vectors=%d", settings.resolve_provider(), len(vectors))
        log_ai_plan(log, settings, vectors)

        return finish(args, settings, log, run_engine(vectors), dashboard)
    except SystemExit:  # Ctrl+C
        show_how_to_continue()
        raise
    finally:
        _cleanup()


if __name__ == "__main__":
    sys.exit(main())
