"""Shared helpers for the S-13 offline self-tests (imported by basename: this directory has no
package marker, so pytest puts it on ``sys.path``)."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from proving.runner.compose import CommandResult

__all__ = ["PRESENT_IMAGE_ID", "BracketedLog", "RecordingRunner"]

PRESENT_IMAGE_ID = b"sha256:" + b"0" * 64
"""What an unscripted ``docker image ls`` answers: one local image id (the image is present)."""


@dataclass
class RecordingRunner:
    """A ``CommandRunner`` that records each command and answers from a script.

    ``answer`` maps a predicate over argv to a ``(returncode, stdout, stderr)`` triple; the first
    matching entry answers. Unmatched commands answer ``(0, b"", b"")``, except ``docker image
    ls <reference>``, which answers ``image_ids[reference]`` (the pinned id per tag, so the
    session's ``PinGuard`` check before and after each ``run``/``up`` holds), else
    ``PRESENT_IMAGE_ID``. Nothing is executed.
    It accepts ``input`` (an ``InputCommandRunner``); each stdin payload is kept in ``inputs``.
    ``commands()`` is ``calls`` without the ``image ls`` reads, for command-sequence assertions.
    """

    script: list[tuple[Any, tuple[int, bytes, bytes]]] = field(default_factory=list)
    calls: list[tuple[tuple[str, ...], dict[str, str]]] = field(default_factory=list)
    inputs: list[tuple[tuple[str, ...], bytes]] = field(default_factory=list)
    image_ids: dict[str, str] = field(default_factory=dict)

    def answer(
        self, predicate: Any, returncode: int, stdout: bytes = b"", stderr: bytes = b""
    ) -> None:
        self.script.append((predicate, (returncode, stdout, stderr)))

    def __call__(
        self,
        argv: Sequence[str],
        env: Mapping[str, str],
        timeout: float,
        input: bytes | None = None,  # noqa: A002 - the runner protocol's own name
    ) -> CommandResult:
        self.calls.append((tuple(argv), dict(env)))
        if input is not None:
            self.inputs.append((tuple(argv), input))
        code, out, err = 0, b"", b""
        if tuple(argv[1:3]) == ("image", "ls"):
            # the runner checks each built image is present before a one-off (S28-05 re-check)
            pinned = self.image_ids.get(argv[-1])
            out = (pinned.encode("ascii") if pinned else PRESENT_IMAGE_ID) + b"\n"
        for predicate, triple in self.script:
            if predicate(tuple(argv)):
                code, out, err = triple
                break
        return CommandResult(tuple(argv), code, out, err, 1.0, 2.0)

    def commands(self) -> list[tuple[tuple[str, ...], dict[str, str]]]:
        """Every recorded call except the ``docker image ls`` reads (pin checks, image ids)."""
        return [(argv, env) for argv, env in self.calls if tuple(argv[1:3]) != ("image", "ls")]


@dataclass
class BracketedLog:
    """A constructed daemon log whose bracket requests are written by the real
    ``counts.bracketed_leg_call``: each "request" appends its own ``GET /api/version`` gin line,
    stamped ``opening`` (before a leg) or ``closing`` (after it), and reports when it was sent.
    ``between`` lines are written after the opening bracket, as the leg's own traffic would be.
    ``write_brackets=False`` sends answered requests whose lines never reach the log."""

    path: Path
    opening: datetime
    closing: datetime
    between: Sequence[str] = ()
    write_brackets: bool = True
    per_window: Sequence[Sequence[str]] | None = None
    """When set, window ``i``'s own lines (the ``i``-th bracketed leg), instead of ``between``."""
    _next_open: bool = True
    _opened: int = 0

    def __post_init__(self) -> None:
        stamp = (self.opening - timedelta(seconds=30)).strftime("%Y/%m/%d - %H:%M:%S")
        self.path.write_text(f'[GIN] {stamp} | 200 | 1ms | 127.0.0.1 | GET  "/api/tags"\n')

    def line(self, moment: datetime, method: str, route: str) -> str:
        stamp = moment.strftime("%Y/%m/%d - %H:%M:%S")
        return f'[GIN] {stamp} | 200 | 1ms | 127.0.0.1 | {method:<4} "{route}"'

    def send(self) -> dict[str, Any]:
        from proving.cases.counts import format_utc

        moment = self.opening if self._next_open else self.closing
        lines = [self.line(moment, "GET", "/api/version")] if self.write_brackets else []
        if self._next_open:
            if self.per_window is None:
                lines += list(self.between)
            elif self._opened < len(self.per_window):
                lines += list(self.per_window[self._opened])
            self._opened += 1
        with self.path.open("a", encoding="utf-8") as handle:
            handle.writelines(f"{text}\n" for text in lines)
        self._next_open = not self._next_open
        return {
            "started_at": format_utc(moment + timedelta(milliseconds=200)),
            "ended_at": format_utc(moment + timedelta(milliseconds=300)),
            "status": 200,
        }

    def wrap(self, call: Callable[..., Any], *, case_id: str) -> Callable[..., Any]:
        from proving.cases.counts import bracketed_leg_call

        return bracketed_leg_call(call, case_id=case_id, send=self.send, sleep=lambda _s: None)
