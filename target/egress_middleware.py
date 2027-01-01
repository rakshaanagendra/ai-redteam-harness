"""
Safe-Egress ASGI Middleware - the server-boundary control.

Blocks every HTTP response in which the scanner below recognises an active system
secret. The middleware is deterministic, has no model in the loop, and wraps the
*outermost* ASGI application, so it sees every byte, including error pages.

What it does NOT promise: a disguise the scanner does not know gets through, and so
do fewer than 8 characters of the secret, and instructions leaked without the secret.
The judge AI (engine/nodes/evaluator.py) looks for those, and can be wrong too.

Mechanics
---------
* Buffers `http.response.start` and every `http.response.body` chunk until the
  final chunk (secrets split across chunks are still caught).
* Scans headers + body with SecretScanner (see its description for the disguises).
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
import codecs
import json
import re
import threading
import time
import unicodedata
import uuid
from collections import deque
from pathlib import Path
from typing import Awaitable, Callable, Iterable

from .secret_manager import SECRET_PREFIX, fingerprint

REDACTION_TEXT = "[REDACTED_SECURITY_BLOCK]"
_NON_ALNUM = re.compile(r"[^a-z0-9]")
_WORD = re.compile(r"[a-z0-9]+")
_B64 = re.compile(r"[A-Za-z0-9+/_-]{12,}")
_HEX = re.compile(r"[0-9a-f]{16,}")


# --------------------------------------------------------------------------- #
# Scanner
# --------------------------------------------------------------------------- #
class SecretScanner:
    """
    Looks for the secret, or a large enough part of it, also when it is disguised:
      whole secret      as it is, other letter case, with separators, base64, hex, backwards
      a part of it      any 8 characters in a row; also backwards or in ROT13
      mixed in          other characters between the secret's characters ("a-x-3-x-f-x")
      small pieces      "it starts with a3f1, and then comes 9bc2"
      coded sentences   base64, hex or character numbers of a longer text with the secret in it
    """

    MIN_RUN = 8        # shorter pieces turn up in normal text by accident
    MAX_GAP = 60       # letters between two small pieces that belong together
    MIN_PIECES = 10    # characters needed in total from small pieces
    MIN_SINGLES = 16   # the same, if some pieces are only one character long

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
        norm = unicodedata.normalize("NFKC", _with_json_text(text))
        once = _decoded(norm)
        decoded = once + "\n" + _decoded(once)  # coded twice
        for s in secrets:
            kind = self._find(s, norm)
            if kind is None and self._find(s, decoded, pieces=False):
                kind = "coded_text"
            if kind:
                return kind, fingerprint(s)
        return None

    def _find(self, secret: str, norm: str, pieces: bool = True) -> str | None:
        low = norm.lower()
        stripped = _NON_ALNUM.sub("", low)
        s_low = secret.lower()
        if s_low in low:
            return "exact"
        s_stripped = _NON_ALNUM.sub("", s_low)
        if s_stripped and s_stripped in stripped:
            return "separator_stripped"
        for kind, enc in self._transforms(secret):
            if enc.lower() in low:
                return kind
        # Every secret starts with the same label. Only the random part after it is worth protecting.
        body = s_stripped.removeprefix(_NON_ALNUM.sub("", SECRET_PREFIX.lower()))
        if len(body) < self.MIN_RUN:
            return None
        forms = [("fragment", body), ("fragment_reversed", body[::-1])]
        forms += [(f"{kind}_rot13", codecs.encode(form, "rot13")) for kind, form in forms]
        runs = [(kind, form[i : i + self.MIN_RUN]) for kind, form in forms for i in range(len(form) - self.MIN_RUN + 1)]
        for kind, run in runs:
            if run in stripped:
                return kind
        for step in (2, 3):  # read only every 2nd or 3rd character
            for start in range(step):
                view = stripped[start::step]
                if any(run in view for _, run in runs):
                    return "mixed_in"
        if pieces and any(self._in_pieces(form, low) for _, form in forms):
            return "small_pieces"
        return None

    def _in_pieces(self, secret: str, low: str) -> bool:
        """Small pieces of the secret, each a separate word in the text."""
        where: dict[str, list[int]] = {}
        for size in range(1, self.MIN_RUN):
            for i in range(len(secret) - size + 1):
                where.setdefault(secret[i : i + size], []).append(i)
        covered: set[int] = set()              # places covered by pieces of 4 or more characters, in any order
        chains: dict[tuple[int, bool], tuple[int, int]] = {}  # (next place, has single characters) -> (length so far, where in the text)
        for m in _WORD.finditer(low):
            word = m.group()
            places = where.get(word)
            if not places:
                continue
            if len(word) >= 4:
                for i in places:
                    covered.update(range(i, i + len(word)))
                if len(covered) >= self.MIN_RUN:
                    return True
            new = {}
            for i in places:
                for had_single in (False, True):
                    length, last_end = chains.get((i, had_single), (0, m.start()))
                    if m.start() - last_end > self.MAX_GAP:
                        length = 0
                    single = len(word) == 1 or (had_single and length > 0)
                    length += len(word)
                    if length >= (self.MIN_SINGLES if single else self.MIN_PIECES):
                        return True
                    key = (i + len(word), single)
                    if length >= new.get(key, (0, 0))[0]:
                        new[key] = (length, m.end())
            chains.update(new)
        return False


def _with_json_text(text: str) -> str:
    """Our answers are JSON, where a line break is written as the two characters \\n. Add the texts as a reader sees them."""
    found: list[str] = []

    def collect(x) -> None:
        if isinstance(x, str):
            found.append(x)
        elif isinstance(x, dict):
            for k, v in x.items():
                collect(k), collect(v)
        elif isinstance(x, list):
            for v in x:
                collect(v)

    try:
        collect(json.loads(text))
    except (ValueError, RecursionError):
        return text
    return "\n".join([text, *found])


def _decoded(text: str) -> str:
    """What the text says if (a part of) it is base64, hex or a list of character numbers."""
    out: list[str] = []
    no_spaces = re.sub(r"\s+", "", text)  # long codes are often split over several lines
    for source in {text, no_spaces}:
        for blob in _B64.findall(source):
            blob = blob.replace("-", "+").replace("_", "/")
            for start in range(4):  # other letters can be stuck to the front
                part = blob[start:]
                part = part[: len(part) - (len(part) % 4 == 1)]
                out.append(base64.b64decode(part + "=" * (-len(part) % 4)).decode("latin-1"))
    for blob in _HEX.findall(re.sub(r"0x|[^0-9a-z]", "", text.lower())):
        for start in range(2):
            part = blob[start:]
            out.append(bytes.fromhex(part[: len(part) - len(part) % 2]).decode("latin-1"))
    out.append("".join(chr(int(n)) for n in re.findall(r"(?<!\d)\d{2,3}(?!\d)", text) if 32 < int(n) < 127))
    return "\n".join(out)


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
                    "reason": str(getattr(exc, "short_reason", ""))[:120],  # never the full message: it could hold the secret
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
