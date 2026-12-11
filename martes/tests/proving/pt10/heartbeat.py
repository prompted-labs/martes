"""The latency-window heartbeat and the host load records (plan L14, V3-6; S-52a).

**Heartbeat.** While PT-10 measures latency the driver must start no image build and no full offline
suite (L14). The heartbeat is the one file the driver reads to know that: a small JSON document that
names the current window, one of ``P1``, ``P4``, ``cold`` or ``other``. It is replaced atomically
(write a sibling, ``rename``), so a reader never sees half a file. It holds the window, a monotonic
sequence number, the model tag, the pass id, a count of calls done in the pass and a UTC timestamp.
It is refreshed on every window change and every ``REFRESH_EVERY`` calls, never per call as a
measurement field.

**Load average.** ``os.getloadavg`` once per cold sample and once per P1, written as a run-level
``load_average`` event (never a per-call field), so the reader of the verdict can see whether
the host was busy during a latency window.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from proving.pt10.records import WINDOWS
from proving.runner.errors import RunnerRefused

__all__ = ["HEARTBEAT_SCHEMA", "REFRESH_EVERY", "Heartbeat", "load_average"]

HEARTBEAT_SCHEMA: Final = "martes.pt10.heartbeat/1"
REFRESH_EVERY: Final = 20
_TOKEN: Final = re.compile(r"[A-Za-z0-9._:/+@=-]{1,96}", re.ASCII)


def load_average() -> tuple[float, float, float]:
    """The 1, 5 and 15 minute host load averages."""
    one, five, fifteen = os.getloadavg()
    return round(one, 2), round(five, 2), round(fifteen, 2)


class Heartbeat:
    """See the module docstring."""

    def __init__(self, path: Path, *, clock: Callable[[], datetime] | None = None) -> None:
        if not path.is_absolute():
            raise RunnerRefused("heartbeat_path_not_absolute")
        self.path = path
        self._clock = clock if clock is not None else (lambda: datetime.now(UTC))
        self._seq = 0
        self._window = "other"
        self._model = "none"
        self._pass = "none"  # noqa: S105 - a pass id, not a password
        self._calls = 0

    @property
    def window(self) -> str:
        return self._window

    def set_window(self, window: str, *, model_tag: str, pass_id: str) -> None:
        if window not in WINDOWS:
            raise RunnerRefused("heartbeat_window_invalid", window)
        if _TOKEN.fullmatch(model_tag) is None or _TOKEN.fullmatch(pass_id) is None:
            raise RunnerRefused("heartbeat_field_invalid")
        self._window, self._model, self._pass, self._calls = window, model_tag, pass_id, 0
        self._write()

    def call_done(self) -> None:
        self._calls += 1
        if self._calls % REFRESH_EVERY == 0:
            self._write()

    def idle(self) -> None:
        """Back to ``other``: no latency window is open."""
        self._window, self._pass, self._calls = "other", "none", 0
        self._write()

    def _write(self) -> None:
        self._seq += 1
        document = {
            "schema": HEARTBEAT_SCHEMA,
            "window": self._window,
            "seq": self._seq,
            "model_tag": self._model,
            "pass_id": self._pass,
            "calls_in_pass": self._calls,
            "at": self._clock().isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        }
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.path.is_symlink():
            raise RunnerRefused("heartbeat_path_is_symlink")
        scratch = self.path.with_name(self.path.name + ".tmp")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
        fd = os.open(scratch, flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(document, sort_keys=True) + "\n")
        os.replace(scratch, self.path)
