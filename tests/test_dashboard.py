"""Dashboard smoke test: page, metrics API and the WebSocket stream (in-process TestClient)."""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("LLM_MODE", "mock")

from fastapi.testclient import TestClient  # noqa: E402

from config import settings  # noqa: E402
from dashboard.server import app  # noqa: E402


def test_dashboard_routes_and_ws():
    with TestClient(app) as client:
        page = client.get("/dashboard")
        assert page.status_code == 200 and "Resilience Engine" in page.text and "chart.js" in page.text.lower()
        assert client.get("/").status_code == 200
        metrics = client.get("/api/metrics").json()
        for key in ("status", "iterations", "tokens_used", "latency", "mitigation", "burn", "vulnerability_score"):
            assert key in metrics
        with client.websocket_connect("/ws") as ws:
            first = json.loads(ws.receive_text())
            assert first["type"] == "metrics" and "mitigation" in first["metrics"]
            # live tail: an event appended to the JSONL must reach the aggregator and the socket
            before = client.get("/api/metrics").json()["mitigation"]["probes_sent"]
            with settings.telemetry_file.open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(json.dumps({"ts": time.time(), "type": "probe_result", "run_id": "dashboard-test", "status": 200,
                                     "latency_ms": 12.5, "egress_blocked": False, "validation_rejected": False}) + "\n")
            deadline = time.time() + 5
            got_event = False
            while time.time() < deadline and not got_event:
                msg = json.loads(ws.receive_text())
                got_event = msg["type"] == "event" and msg["event"].get("run_id") == "dashboard-test"
            assert got_event, "tailed event never reached the websocket"
            assert client.get("/api/metrics").json()["mitigation"]["probes_sent"] == before + 1


if __name__ == "__main__":
    test_dashboard_routes_and_ws()
    print("ALL PASSED")
