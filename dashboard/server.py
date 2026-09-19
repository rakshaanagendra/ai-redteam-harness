"""
Observability dashboard - FastAPI + WebSocket.

Run:  python -m uvicorn dashboard.server:app --host 127.0.0.1 --port 8020
Route /dashboard (and /) serves the Tailwind + Chart.js UI; /ws streams metric
snapshots and raw events; /api/metrics returns the current snapshot.

The server tails logs/telemetry.jsonl (written by the engine, possibly in another
process) and replays it through the same MetricsAggregator the engine uses, so
both sides agree on every number.
"""
from __future__ import annotations

import asyncio
import json
import logging
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse

from config import settings
from engine.telemetry import MetricsAggregator

log = logging.getLogger("dashboard")
STATIC = Path(__file__).resolve().parent / "static"

agg = MetricsAggregator()
_clients: set[WebSocket] = set()
_offset = 0
_lock = asyncio.Lock()


async def _broadcast(payload: dict) -> None:
    dead = []
    data = json.dumps(payload, default=str)
    for ws in list(_clients):
        try:
            await ws.send_text(data)
        except Exception:  # noqa: BLE001
            dead.append(ws)
    for ws in dead:
        _clients.discard(ws)


def _read_new_lines() -> list[dict]:
    """Incremental tail with truncation detection."""
    global _offset
    path = settings.telemetry_file
    if not path.exists():
        return []
    size = path.stat().st_size
    if size < _offset:  # file truncated / rotated
        _offset = 0
        agg.reset()
    if size == _offset:
        return []
    events: list[dict] = []
    with path.open("rb") as fh:  # binary: byte offsets stay exact regardless of platform newlines
        fh.seek(_offset)
        while True:
            line = fh.readline()
            if not line or not line.endswith(b"\n"):
                break  # EOF or a partial write; pick it up next tick
            _offset += len(line)
            try:
                events.append(json.loads(line.decode("utf-8")))
            except ValueError:
                continue
    return events


async def _tail_loop() -> None:
    tick = 0
    while True:
        try:
            events = _read_new_lines()
            for ev in events:
                agg.ingest(ev)
                await _broadcast({"type": "event", "event": ev})
            tick += 1
            if events or tick % 2 == 0:
                await _broadcast({"type": "metrics", "metrics": agg.snapshot()})
        except Exception as exc:  # noqa: BLE001
            log.warning("tail loop error: %s", exc)
        await asyncio.sleep(0.5)


@asynccontextmanager
async def _lifespan(_: FastAPI):
    for ev in _read_new_lines():  # replay history so a late-started dashboard shows the current run
        agg.ingest(ev)
    task = asyncio.create_task(_tail_loop())
    try:
        yield
    finally:
        task.cancel()


app = FastAPI(title="Resilience Engine Dashboard", docs_url=None, redoc_url=None, lifespan=_lifespan)


@app.get("/")
@app.get("/dashboard")
async def dashboard_page():
    return FileResponse(STATIC / "index.html", media_type="text/html")


@app.get("/api/metrics")
async def api_metrics():
    return agg.snapshot()


@app.get("/api/target")
async def api_target():
    try:
        async with httpx.AsyncClient(timeout=2.0) as c:
            r = await c.get(f"{settings.target_base_url}/health")
        return {"reachable": r.status_code == 200, "health": r.json()}
    except Exception as exc:  # noqa: BLE001
        return JSONResponse({"reachable": False, "error": type(exc).__name__})


@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    await ws.accept()
    _clients.add(ws)
    try:
        await ws.send_text(json.dumps({"type": "metrics", "metrics": agg.snapshot()}, default=str))
        while True:
            await ws.receive_text()  # client pings; content ignored
    except WebSocketDisconnect:
        pass
    except Exception:  # noqa: BLE001
        pass
    finally:
        _clients.discard(ws)
