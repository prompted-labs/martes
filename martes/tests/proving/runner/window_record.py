"""The run-window record, which fails closed (FU-M0-67 F4; plan S-52a).

At M0, 20 window run records (and S-25's) were written with no logs, no images, no docker
commands and zero duration: a record that looked like evidence and held none (S-29 lens 2 F4).
A window record here **cannot be written in that state**. ``WindowRecord.write`` refuses
(``window_record_incomplete``, naming each missing part by code) unless **all** of these hold:

* ``duration``: the window ended after it started (a zero or negative duration is refused);
* ``images``: at least the required image kinds (default ``engine`` and ``test_runner``) each carry
  an observed ``sha256:`` image id, recorded against its pin;
* ``commands``: the session's command log holds at least one line for the run (``count_commands``);
* ``logs``: at least one saved log with a byte count above zero and a hash, with its canary and
  credential scan count (L11: logs are saved per window after a count-only scan).

The record names counts, hashes, ids and times only. It never holds a log's text, an address, a
credential or a request. It is written once (``O_EXCL``), 0600, and never overwritten.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from proving.runner.errors import RunnerRefused
from proving.runner.ids import check_run_id, check_step_id

__all__ = [
    "REQUIRED_IMAGE_KINDS",
    "WINDOW_SCHEMA",
    "ImageObservation",
    "LogObservation",
    "WindowRecord",
    "count_commands",
    "images_from",
]

WINDOW_SCHEMA: Final = "martes.proving-window/1"
REQUIRED_IMAGE_KINDS: Final = ("engine", "test_runner")
_IMAGE_ID: Final = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
_HEX64: Final = re.compile(r"[0-9a-f]{64}", re.ASCII)
_NAME: Final = re.compile(r"[a-z][a-z0-9_.-]{0,47}", re.ASCII)


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def count_commands(command_log: Path) -> int:
    """The number of JSON lines in a session command log (0 when it does not exist)."""
    try:
        data = command_log.read_bytes()
    except OSError:
        return 0
    return sum(1 for line in data.splitlines() if line.strip())


@dataclass(frozen=True)
class ImageObservation:
    kind: str
    observed: str
    pinned: str


@dataclass(frozen=True)
class LogObservation:
    """One saved log: its name, size, hash and the count-only scan result (never its text)."""

    name: str
    size_bytes: int
    sha256: str
    scan_matches: int


@dataclass(frozen=True)
class WindowRecord:
    step_id: str
    run_id: str
    label: str
    started: datetime
    ended: datetime
    images: Sequence[ImageObservation]
    command_lines: int
    logs: Sequence[LogObservation]
    daemon_version: str | None = None
    required_images: Sequence[str] = REQUIRED_IMAGE_KINDS

    def problems(self) -> tuple[str, ...]:
        """The codes of every part that is missing or empty (empty means the record is whole)."""
        out: list[str] = []
        if self.started.tzinfo is None or self.ended.tzinfo is None:
            out.append("timestamps_not_aware")
        elif self.ended <= self.started:
            out.append("zero_duration")
        seen = {i.kind: i for i in self.images}
        for kind in self.required_images:
            image = seen.get(kind)
            if (
                image is None
                or _IMAGE_ID.fullmatch(image.observed) is None
                or _IMAGE_ID.fullmatch(image.pinned) is None
            ):
                out.append(f"no_image_{kind}")
        if self.command_lines < 1:
            out.append("no_docker_commands")
        good_logs = [
            log
            for log in self.logs
            if log.size_bytes > 0 and _HEX64.fullmatch(log.sha256) and _NAME.fullmatch(log.name)
        ]
        if not good_logs:
            out.append("no_logs")
        return tuple(out)

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": WINDOW_SCHEMA,
            "step_id": self.step_id,
            "run_id": self.run_id,
            "label": self.label,
            "started_at": _iso(self.started),
            "ended_at": _iso(self.ended),
            "duration_s": round((self.ended - self.started).total_seconds(), 3),
            "images": {
                i.kind: {
                    "observed": i.observed,
                    "pinned": i.pinned,
                    "matches_pin": i.observed == i.pinned,
                }
                for i in self.images
            },
            "command_lines": self.command_lines,
            "logs": [
                {
                    "name": log.name,
                    "size_bytes": log.size_bytes,
                    "sha256": log.sha256,
                    "scan_matches": log.scan_matches,
                }
                for log in self.logs
            ],
            "daemon_version": self.daemon_version,
        }

    def write(self, path: Path) -> Path:
        """Write the record, or refuse with every problem named. Never overwrites."""
        check_step_id(self.step_id)
        check_run_id(self.run_id)
        if _NAME.fullmatch(self.label) is None:
            raise RunnerRefused("window_label_invalid")
        problems = self.problems()
        if problems:
            raise RunnerRefused("window_record_incomplete", ",".join(problems))
        data = (json.dumps(self.as_dict(), sort_keys=True, indent=2) + "\n").encode("utf-8")
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        return path


def images_from(record_images: Mapping[str, Mapping[str, Any]]) -> tuple[ImageObservation, ...]:
    """``RunRecord`` image entries (``record_image``) as observations."""
    return tuple(
        ImageObservation(kind, str(v["observed"]), str(v["pinned"]))
        for kind, v in sorted(record_images.items())
    )
