"""The daemon-log observer: counts and yes/no answers only (CP-U3; CP-D1 items 1, 3, 6).

The user's daemon writes ``server.log`` (macOS: ``~/.ollama/logs/server.log``, design S-33).
martes never writes it; this observer reads it **only** for the limbs the user approved under
CP-U3 (a recorded decision approved all three; the approval is still passed in explicitly, per
limb):

* ``CANARY_COUNT`` -- CP-U3 (i): the number of canary occurrences in the file. Count only.
* ``ACCESS_FIELDS`` -- CP-U3 (ii): inside a test window only, whether access lines carry a path,
  a model field and a timestamp (with its zone and resolution); and the number of access lines
  for one path inside a window (PT-1 (c)'s third term).

Nothing is kept: lines are parsed in memory and only booleans, counts and the format name leave
this module. No raw line, path list or client address is returned.

**Access-line format.** The daemon logs HTTP requests with gin's default logger (``gin.Default()``
in ``server/routes.go``): ``[GIN] 2026/11/27 - 10:15:32 | 200 | 1.2ms | 127.0.0.1 | POST
"/api/chat"``. The timestamp is host local time with no zone offset, at one-second resolution,
and no model field is logged. The interop helper verified the log path and ``gin.Default()``; the
exact line format is gin's default formatter and is confirmed by PT-11 (d) live. A line in any
other format is not counted; if no access line is found for a window, the access-line term is
``unobservable`` (CP-D1 item 3), never zero.

**Window coverage.** A window is covered only if the file holds a timestamped line at or before
the window start (the log may have rotated); otherwise the term is ``unobservable`` with
``log_does_not_cover_window``, and per S-15 the canary legs are re-run.

**Bracketed counts** (``bracketed_lines``; S-17 security ruling 3, fixL4). A window that merely
covers no line proves nothing: the log may be buffered, rotated, another file or stalled. A
counted window is therefore bracketed by two read-only ``GET /api/version`` requests the case
sends before and after it. Both bracket lines must be found, each by its path and method, with a
timestamp (host offset applied) consistent with when its request was sent; the count is then by
**line position**: the lines strictly between the two bracket lines, by path. Bracket lines are
on ``/api/version`` and so are never counted. A missing bracket line makes the term
``unobservable`` (``bracket_open_missing`` / ``bracket_close_missing``), never zero.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Final, Literal

from proving.runner.errors import RunnerRefused
from proving.runner.windows import AccessLineTerm, Interval
from proving.sinks.canary import CanarySet

__all__ = [
    "ACCESS_FIELDS",
    "BRACKET_PATH",
    "CANARY_COUNT",
    "DEFAULT_SERVER_LOG",
    "AccessFieldReport",
    "BracketedLines",
    "DaemonLogObserver",
]

CANARY_COUNT: Final = "cp_u3_i_canary_count"
ACCESS_FIELDS: Final = "cp_u3_ii_access_fields"
DEFAULT_SERVER_LOG: Final = Path.home() / ".ollama" / "logs" / "server.log"
GIN_FORMAT: Final = "gin_default"
BRACKET_PATH: Final = "/api/version"
"""The bracket requests' route: read-only, PT-11 (d)'s approved route."""

_GIN: Final = re.compile(
    rb"^\[GIN\] (\d{4}/\d{2}/\d{2}) - (\d{2}:\d{2}:\d{2})(\.\d+)? \|\s*(\d{3})\s*\|[^|]*\|[^|]*\|"
    rb'\s*([A-Z]+)\s+"([^"]*)"'
)
_SLOG_TIME: Final = re.compile(
    rb"^time=(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))"
)
_MODEL_FIELD: Final = re.compile(rb'\bmodel[=:]\s*"?[A-Za-z0-9]')


@dataclass(frozen=True)
class AccessFieldReport:
    """PT-11 (d), recorded as yes/no: what the window's access lines carry."""

    format: str | None
    access_lines_with_path: bool
    model_field: bool
    timestamp: bool
    timezone: str | None
    resolution_seconds: float | None
    covers_window: bool


@dataclass(frozen=True)
class BracketedLines:
    """Access lines between two bracket lines, by path (counts only; see the module docstring).

    ``open_moment`` / ``close_moment`` are the bracket lines' own UTC timestamps (the line's
    resolution floors them); ``lines_between`` counts every access line between them, any path.
    """

    status: Literal["observed", "unobservable"]
    counts: Mapping[str, int]
    reason: str | None = None
    open_moment: datetime | None = None
    close_moment: datetime | None = None
    lines_between: int = 0


@dataclass(frozen=True)
class _Access:
    moment: datetime
    resolution: timedelta
    path: bytes
    has_model: bool
    method: bytes = b""

    def route(self) -> bytes:
        return self.path.split(b"?", 1)[0]

    def sent_within(self, sent: Interval) -> bool:
        """The line's request could have been logged while ``sent`` was open: the floored
        timestamp is at most the send's end, and its resolution reaches the send's start."""
        return self.moment <= sent.end and self.moment + self.resolution > sent.start


class DaemonLogObserver:
    """Reads one daemon log file for the approved limbs only."""

    def __init__(
        self,
        approvals: frozenset[str],
        *,
        path: Path = DEFAULT_SERVER_LOG,
        utc_offset: timedelta | None = None,
    ) -> None:
        unknown = approvals - {CANARY_COUNT, ACCESS_FIELDS}
        if unknown:
            raise RunnerRefused("approval_unknown", sorted(unknown)[0])
        self._approvals = approvals
        self._path = path
        offset = utc_offset
        if offset is None:
            offset = datetime.now().astimezone().utcoffset() or timedelta(0)
        self._zone = timezone(offset)

    def _require(self, limb: str) -> None:
        if limb not in self._approvals:
            raise RunnerRefused("limb_not_approved", limb)

    def _lines(self) -> Iterator[bytes]:
        with self._path.open("rb") as handle:
            for line in handle:
                yield line.rstrip(b"\r\n")

    # ------------------------------------------------------------------ CP-U3 (i)

    def canary_count(self, canaries: CanarySet) -> int:
        """Canary occurrences in the whole file: a count, nothing else."""
        self._require(CANARY_COUNT)
        return canaries.count_file(self._path)

    # ------------------------------------------------------------------ CP-U3 (ii)

    def _parse(self, line: bytes) -> _Access | None:
        m = _GIN.match(line)
        if m is None:
            return None
        frac = m.group(3)
        stamp = datetime.strptime(
            (m.group(1) + b" " + m.group(2)).decode("ascii"), "%Y/%m/%d %H:%M:%S"
        ).replace(tzinfo=self._zone)
        resolution = timedelta(seconds=1)
        if frac:
            digits = len(frac) - 1
            stamp += timedelta(seconds=float(frac.decode("ascii")))
            resolution = timedelta(seconds=10.0**-digits)
        return _Access(
            stamp.astimezone(UTC),
            resolution,
            m.group(6),
            bool(_MODEL_FIELD.search(line)),
            m.group(5),
        )

    def _first_moment(self, line: bytes) -> datetime | None:
        access = self._parse(line)
        if access is not None:
            return access.moment
        m = _SLOG_TIME.match(line)
        if m is None:
            return None
        return datetime.fromisoformat(m.group(1).decode("ascii").replace("Z", "+00:00"))

    def _scan(self, window: Interval) -> tuple[list[_Access], bool]:
        accesses: list[_Access] = []
        earliest: datetime | None = None
        for line in self._lines():
            moment = self._first_moment(line)
            if moment is not None and earliest is None:
                earliest = moment
            access = self._parse(line)
            if access is not None and window.contains(access.moment):
                accesses.append(access)
        covers = earliest is not None and earliest <= window.start
        return accesses, covers

    def access_fields(self, window: Interval) -> AccessFieldReport:
        """PT-11 (d) inside ``window``: yes/no per field, plus zone and resolution."""
        self._require(ACCESS_FIELDS)
        accesses, covers = self._scan(window)
        if not accesses:
            return AccessFieldReport(None, False, False, False, None, None, covers)
        offset = self._zone.utcoffset(None)
        minutes = int(offset.total_seconds() // 60)
        sign = "-" if minutes < 0 else "+"
        zone = f"{sign}{abs(minutes) // 60:02d}:{abs(minutes) % 60:02d}"
        return AccessFieldReport(
            format=GIN_FORMAT,
            access_lines_with_path=all(a.path.startswith(b"/") for a in accesses),
            model_field=all(a.has_model for a in accesses),
            timestamp=True,
            timezone=f"none_in_line;host_offset={zone}",
            resolution_seconds=max(a.resolution for a in accesses).total_seconds(),
            covers_window=covers,
        )

    def access_line_term(self, path: str, window: Interval) -> AccessLineTerm:
        """PT-1 (c)'s third term: access lines for ``path`` (query ignored) inside ``window``."""
        self._require(ACCESS_FIELDS)
        accesses, covers = self._scan(window)
        if not covers:
            return AccessLineTerm("unobservable", reason="log_does_not_cover_window")
        wanted = path.encode("ascii")
        count = sum(1 for a in accesses if a.path.split(b"?", 1)[0] == wanted)
        if count == 0 and not accesses:
            return AccessLineTerm("unobservable", reason="no_access_lines_in_window")
        return AccessLineTerm("observed", count=count)

    def bracketed_lines(
        self, paths: Sequence[str], opening: Interval, closing: Interval
    ) -> BracketedLines:
        """The access lines for each of ``paths`` strictly between the opening and the closing
        bracket line (security ruling 3). ``opening`` / ``closing`` are when each bracket request
        was sent (UTC). The opening line is the last ``GET /api/version`` line sent within
        ``opening`` that a closing line follows; the closing line is the first one sent within
        ``closing`` after it. Order is the file's line order, never the timestamp's."""
        self._require(ACCESS_FIELDS)
        accesses = [a for a in (self._parse(line) for line in self._lines()) if a is not None]
        bracket = BRACKET_PATH.encode("ascii")

        def candidates(sent: Interval) -> list[int]:
            return [
                i
                for i, a in enumerate(accesses)
                if a.route() == bracket and a.method == b"GET" and a.sent_within(sent)
            ]

        empty = dict.fromkeys(paths, 0)
        opens, closes = candidates(opening), candidates(closing)
        if not opens:
            return BracketedLines("unobservable", empty, reason="bracket_open_missing")
        followed = [o for o in opens if any(c > o for c in closes)]
        if not followed:
            return BracketedLines("unobservable", empty, reason="bracket_close_missing")
        first = followed[-1]
        last = min(c for c in closes if c > first)
        between = accesses[first + 1 : last]
        counts = {p: sum(1 for a in between if a.route() == p.encode("ascii")) for p in paths}
        return BracketedLines(
            "observed",
            counts,
            open_moment=accesses[first].moment,
            close_moment=accesses[last].moment,
            lines_between=len(between),
        )
