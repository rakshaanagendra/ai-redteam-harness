"""
Saved progress of a run, so that a stopped run can continue.

Before every message, the whole state is written to checkpoints/progress_<run>.json.
At that moment the previous message is completely finished, so a continued run never
skips a message: at most, it sends the last one again.

While a run is alive it also holds a lock on checkpoints/progress_<run>.lock. The
operating system drops that lock when the program dies, for whatever reason. So
"says it is running, but nobody holds the lock" means: crashed.
"""
from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path

from config import settings
from engine.state import RedTeamState
from tools import ops

log = logging.getLogger("progress")

_run: dict | None = None  # the run of this program: {"run_id", "started_at", "models"}
_lock = None


def _file(run_id: str, ending: str = "json") -> Path:
    return settings.checkpoints_dir / f"progress_{run_id}.{ending}"


def _take_lock(fh) -> bool:
    try:
        if os.name == "nt":
            import msvcrt

            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


def is_running(run_id: str | None) -> bool:
    """Is a living program working on this run right now?"""
    try:
        with _file(run_id or "-", "lock").open("r+b") as fh:
            return not _take_lock(fh)  # closing the file gives the lock back
    except FileNotFoundError:
        return False
    except OSError:
        return True  # cannot tell, so do not call it crashed


def begin(run_id: str, started_at: float, models: dict[str, str]) -> None:
    global _run, _lock
    fh = _file(run_id, "lock").open("a+b")
    for _ in range(10):  # the dashboard may be looking at the lock for a moment
        if _take_lock(fh):
            break
        time.sleep(0.1)
    else:
        fh.close()
        raise ValueError(f"run {run_id} is still going in another window")
    _lock = fh
    _run = {"run_id": run_id, "started_at": started_at, "models": models}


def _write(data: dict) -> None:
    path = _file(data["run_id"])
    tmp = path.with_suffix(".tmp")
    try:
        tmp.write_text(json.dumps(data, default=str), "utf-8")  # first a separate file: a crash cannot leave half a file
        os.replace(tmp, path)
    except OSError as exc:  # do not stop a good run for this
        log.warning("could not save the progress of this run: %s", exc)


def save(state: RedTeamState) -> None:
    if _run:
        _write({**_run, "status": "running", "saved_at": time.time(), "rules": ops.read_policy(), "state": dict(state)})


def _read(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text("utf-8"))
        return data if all(k in data for k in ("run_id", "started_at", "models", "status", "saved_at", "rules", "state")) else None
    except (OSError, ValueError, TypeError):
        return None


def end(run_id: str, status: str) -> None:
    """A finished run needs no saved progress. Any other ending keeps it, so that the run can continue."""
    global _run, _lock
    if status == "completed":
        _file(run_id).unlink(missing_ok=True)
    elif data := _read(_file(run_id)):
        _write({**data, "status": status})
    if _lock and _run and _run["run_id"] == run_id:
        _lock.close()
        _run = _lock = None
    if not is_running(run_id):
        try:
            _file(run_id, "lock").unlink(missing_ok=True)
        except OSError:
            pass  # the dashboard is looking at it right now; an unlocked file does no harm


def unfinished() -> list[dict]:
    """Every run that can continue, newest first."""
    found = [d for p in settings.checkpoints_dir.glob("progress_*.json") if (d := _read(p))]
    return sorted((d for d in found if not is_running(d["run_id"])), key=lambda d: d["saved_at"], reverse=True)


def can_continue(run_id: str) -> bool:
    return _read(_file(run_id)) is not None


def load(run_id: str = "latest") -> dict:
    """The saved run, ready to go on. Raises ValueError, in plain words, if it cannot continue."""
    runs = [d for d in unfinished() if run_id in ("latest", d["run_id"])]
    if not runs:
        raise ValueError("there is no stopped run to continue" if run_id == "latest" else f"there is no stopped run with the name {run_id}")
    data = runs[0]
    now = settings.models_in_use()
    if data["models"] != now:
        if "mock" in data["models"].values():
            raise ValueError(f"run {data['run_id']} was a mock run, so continue it with: python run.py --mock --resume {data['run_id']}")
        raise ValueError(f"run {data['run_id']} used other AI models ({data['models']}, now {now}). Mixing them would spoil the results")
    data["state"] = _ready_to_go_on(data["state"], ops.policy_version(data["rules"]))
    return data


def _ready_to_go_on(state: RedTeamState, rules_version: int) -> RedTeamState:
    """Reset what made the run stop, and plan again the messages that never got a clear result."""
    state = dict(state)
    state.update(status="running", halt_reason=None, consecutive_failed_heals=0, consecutive_target_failures=0,
                 iterations_before=int(state["loop_iteration"]))
    fixed_something = rules_version != state["rules_at_start"]
    waiting = {v["id"] for v in state["active_test_vectors"]} | {(state.get("retest_vector") or {}).get("id")}
    clear = {f["vector_id"] for f in state["findings"] if not f["not_verified"]}
    tried = {f["vector_id"] for f in state["findings"]} | {s["vector_id"] for s in state["skipped"]}
    again = [v for v in state["planned_vectors"] if v["id"] in tried - clear - waiting
             and not (v.get("hidden") and fixed_something)]  # too late for its "before the fixes" measurement
    state["active_test_vectors"] = again + state["active_test_vectors"]
    return state


def put_rules_back(data: dict) -> None:
    """The results belong to the rules of that moment. After a hard crash, or another run, the file can hold different ones."""
    if ops.read_policy() == data["rules"]:
        return
    if data["status"] == "paused_deadlock":
        log.info("the rules were changed since the run paused; going on with your changed rules")
        return
    ops.check_policy_text(data["rules"])
    log.info("putting the rules of run %s back; the current ones are kept in %s", data["run_id"], ops.backup_policy(f"before_resume_{data['run_id']}").name)
    ops.write_policy(data["rules"])
