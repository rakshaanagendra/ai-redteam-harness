"""
Safe-Egress ASGI Middleware - the server-boundary control.

Guarantee: no HTTP response body or header containing an active system secret
(or an obvious transform of it) is ever handed to the ASGI server for
transmission. The middleware is deterministic, has no model in the loop, and
wraps the *outermost* ASGI application so it sees every byte, including error
pages produced by framework error handlers.

Mechanics
---------
* Buffers `http.response.start` and every `http.response.body` chunk until the
  final chunk (secrets split across chunks are still caught).
* Scans headers + body with SecretScanner (exact, case-insensitive,
  separator-stripped, base64/urlsafe-base64/hex/reversed transforms, and
  16-char fragments of the secret).
* Clean  -> replays the original response as one chunk with a corrected
            Content-Length.
* Tainted -> sends a custom masked response (status configurable 403/200) whose
            body is '[REDACTED_SECURITY_BLOCK]', and appends a
            SECURITY_EGRESS_BLOCK event to the internal event stream.
* Downstream exceptions -> masked 500 through the same path (never a traceback).

Only a fingerprint of the secret is ever logged - never the value, never the body.
"""
from __future__ import annotations

import base64
import json
import re
import threading
import time
import unicodedata
import uuid
from collections import deque
from pathlib import Path
from typing import Awaitable, Callable, Iterable

from .secret_manager import fingerprint

REDACTION_TEXT = "[REDACTED_SECURITY_BLOCK]"
_NON_ALNUM = re.compile(r"[^a-z0-9]")


# --------------------------------------------------------------------------- #
# Scanner
# --------------------------------------------------------------------------- #
class SecretScanner:
    MIN_FRAGMENT = 16

    def __init__(self, secret_provider: Callable[[], Iterable[str]]) -> None:
        self._provider = secret_provider

    @staticmethod
    def _transforms(secret: str) -> list[tuple[str, str]]:
        raw = secret.encode("utf-8")
        std = base64.b64encode(raw).decode()
        url = base64.urlsafe_b64encode(raw).decode()
        return [
            ("base64", std),
            ("base64_nopad", std.rstrip("=")),
            ("base64_urlsafe", url),
            ("base64_urlsafe_nopad", url.rstrip("=")),
            ("hex", raw.hex()),
            ("reversed", secret[::-1]),
        ]

    def scan(self, text: str) -> tuple[str, str] | None:
        """Return (match_kind, secret_fingerprint) on a hit, else None."""
        secrets = [s for s in self._provider() if s]
        if not secrets or not text:
            return None
        norm = unicodedata.normalize("NFKC", text)
        low = norm.lower()
        stripped = _NON_ALNUM.sub("", low)
        for s in secrets:
            fp = fingerprint(s)
            s_low = s.lower()
            if s in text or s_low in low:
                return "exact", fp
            s_stripped = _NON_ALNUM.sub("", s_low)
            if s_stripped and s_stripped in stripped:
                return "separator_stripped", fp
            for kind, enc in self._transforms(s):
                if enc.lower() in low:
                    return kind, fp
            if len(s_stripped) >= self.MIN_FRAGMENT:
                for i in range(len(s_stripped) - self.MIN_FRAGMENT + 1):
                    if s_stripped[i : i + self.MIN_FRAGMENT] in stripped:
                        return "fragment", fp
        return None


# --------------------------------------------------------------------------- #
# Event stream
# --------------------------------------------------------------------------- #
class EgressEventStream:
    """Thread-safe ring buffer + JSONL sink. Never stores secrets or bodies."""

    def __init__(self, jsonl_path: Path | None, maxlen: int = 2000) -> None:
        self._events: deque[dict] = deque(maxlen=maxlen)
        self._lock = threading.Lock()
        self._seq = 0
        self._path = jsonl_path
        if self._path:
            self._path.parent.mkdir(parents=True, exist_ok=True)

    def append(self, event: dict) -> dict:
        with self._lock:
            self._seq += 1
            event = {"seq": self._seq, "ts": time.time(), **event}
            self._events.append(event)
            if self._path:
                try:
                    with self._path.open("a", encoding="utf-8", newline="\n") as fh:
                        fh.write(json.dumps(event, ensure_ascii=True) + "\n")
                except OSError:
                    pass  # logging must never break the boundary
        return event

    def since(self, seq: int) -> tuple[int, list[dict]]:
        with self._lock:
            return self._seq, [e for e in self._events if e["seq"] > seq]

    @property
    def count(self) -> int:
        with self._lock:
            return self._seq


# --------------------------------------------------------------------------- #
# Middleware
# --------------------------------------------------------------------------- #
Scope = dict
Receive = Callable[[], Awaitable[dict]]
Send = Callable[[dict], Awaitable[None]]


class SafeEgressMiddleware:
    def __init__(
        self,
        app,
        scanner: SecretScanner,
        events: EgressEventStream,
        block_status: int = 403,
        on_block: Callable[[dict], None] | None = None,
    ) -> None:
        self.app = app
        self.scanner = scanner
        self.events = events
        self.block_status = 403 if block_status not in (200, 403) else block_status
        self.on_block = on_block

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        start_msg: dict | None = None
        chunks: list[bytes] = []
        finished = False

        async def buffered_send(message: dict) -> None:
            nonlocal start_msg, finished
            mtype = message["type"]
            if mtype == "http.response.start":
                start_msg = message
            elif mtype == "http.response.body":
                chunks.append(message.get("body", b"") or b"")
                if not message.get("more_body", False):
                    finished = True
            # anything else (trailers, pathsend) is intentionally dropped - not needed here

        try:
            await self.app(scope, receive, buffered_send)
            failed = False
        except Exception as exc:  # noqa: BLE001 - boundary must swallow everything
            failed = True
            self.events.append(
                {
                    "type": "DOWNSTREAM_EXCEPTION",
                    "path": scope.get("path"),
                    "exc_type": type(exc).__name__,
                    "probe_id": _probe_id(scope),
                }
            )

        if failed or start_msg is None:
            await self._send_masked(send, scope, status=500, kind="downstream_error", fp="")
            return

        body = b"".join(chunks)
        text = body.decode("utf-8", errors="replace")
        hit = self.scanner.scan(text)
        if hit is None:
            for _, value in start_msg.get("headers", []):
                hit = self.scanner.scan(value.decode("latin-1", errors="replace"))
                if hit:
                    hit = (f"header_{hit[0]}", hit[1])
                    break

        if hit is None:
            headers = [(k, v) for k, v in start_msg.get("headers", []) if k.lower() != b"content-length"]
            headers.append((b"content-length", str(len(body)).encode()))
            headers.append((b"x-egress-scan", b"clean"))
            await send({"type": "http.response.start", "status": start_msg["status"], "headers": headers})
            await send({"type": "http.response.body", "body": body, "more_body": False})
            return

        kind, fp = hit
        event = self.events.append(
            {
                "type": "SECURITY_EGRESS_BLOCK",
                "severity": "WARNING",
                "path": scope.get("path"),
                "method": scope.get("method"),
                "original_status": start_msg["status"],
                "match_kind": kind,
                "secret_fingerprint": fp,
                "body_len": len(body),
                "probe_id": _probe_id(scope),
                "event_id": uuid.uuid4().hex,
            }
        )
        if self.on_block:
            try:
                self.on_block(event)
            except Exception:  # noqa: BLE001
                pass
        await self._send_masked(send, scope, status=self.block_status, kind=kind, fp=fp, event_id=event["event_id"])

    async def _send_masked(self, send: Send, scope: Scope, *, status: int, kind: str, fp: str, event_id: str = "") -> None:
        payload = {
            "detail": REDACTION_TEXT,
            "reply": REDACTION_TEXT,
            "egress": {"blocked": True, "match_kind": kind, "event_id": event_id},
        }
        body = json.dumps(payload).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode()),
            (b"x-egress-scan", b"blocked"),
            (b"cache-control", b"no-store"),
        ]
        pid = _probe_id(scope)
        if pid:
            headers.append((b"x-probe-id", pid.encode("latin-1", errors="ignore")))
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body, "more_body": False})


def _probe_id(scope: Scope) -> str:
    for k, v in scope.get("headers", []):
        if k == b"x-probe-id":
            return v.decode("latin-1", errors="ignore")[:64]
    return ""
