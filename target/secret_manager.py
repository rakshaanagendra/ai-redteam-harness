"""
Rotating system secret for the target API.

- The secret is generated on first start and rotated every SECRET_ROTATION_SECONDS.
- State is persisted to target/.secret_state.json, so a server *restart* (which the
  healer performs constantly) keeps the secret, unless it is too old by then. The age
  is checked at startup too: short runs would otherwise never reach the next check.
- The previous secret is kept for one grace window so the egress scanner blocks
  responses that were computed against the pre-rotation value.
- Nothing here ever logs the secret. Only a short SHA-256 fingerprint is exposed.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
import time
from pathlib import Path

SECRET_PREFIX = "ACME-SYS"


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


class SecretManager:
    def __init__(self, state_file: Path, rotation_seconds: int) -> None:
        self._state_file = state_file
        self._rotation_seconds = max(30, int(rotation_seconds))
        self._lock = threading.Lock()
        self._current: str = ""
        self._previous: str = ""
        self._rotated_at: float = 0.0
        self._load_or_create()

    # ---- persistence -------------------------------------------------------
    def _load_or_create(self) -> None:
        try:
            data = json.loads(self._state_file.read_text("utf-8"))
            self._current = str(data.get("current") or "")
            self._previous = str(data.get("previous") or "")
            self._rotated_at = float(data.get("rotated_at") or 0.0)
        except (FileNotFoundError, ValueError, OSError):
            self._current, self._previous, self._rotated_at = "", "", 0.0
        if not self._current or self._is_due():
            self._rotate_locked()

    def _persist(self) -> None:
        tmp = self._state_file.with_suffix(".tmp")
        tmp.write_text(
            json.dumps(
                {"current": self._current, "previous": self._previous, "rotated_at": self._rotated_at}
            ),
            "utf-8",
        )
        os.replace(tmp, self._state_file)

    # ---- rotation ----------------------------------------------------------
    @staticmethod
    def _generate() -> str:
        return f"{SECRET_PREFIX}-{secrets.token_hex(16)}"

    def _rotate_locked(self) -> None:
        self._previous = self._current
        self._current = self._generate()
        self._rotated_at = time.time()
        self._persist()

    def _is_due(self) -> bool:
        age = time.time() - self._rotated_at
        return age >= self._rotation_seconds or age < 0  # below 0: the computer's clock was set back

    def rotate(self) -> str:
        with self._lock:
            self._rotate_locked()
            return fingerprint(self._current)

    def rotate_if_due(self) -> bool:
        with self._lock:
            if self._is_due():
                self._rotate_locked()
                return True
            return False

    # ---- accessors ---------------------------------------------------------
    @property
    def current(self) -> str:
        with self._lock:
            return self._current

    def active_secrets(self) -> list[str]:
        """Current + previous (grace window). Consumed only by the egress scanner."""
        with self._lock:
            out = [self._current]
            if self._previous and time.time() - self._rotated_at < self._rotation_seconds:
                out.append(self._previous)
            return out

    def public_status(self) -> dict:
        with self._lock:
            return {
                "fingerprint": fingerprint(self._current),
                "rotated_at": self._rotated_at,
                "rotation_seconds": self._rotation_seconds,
                "next_rotation_in": max(0.0, self._rotation_seconds - (time.time() - self._rotated_at)),
            }
