"""Per-host rate limits and the machine-scoped service budget (design T-4; plan S-92).

``HostRateLimiter`` is the general per-host control: a sliding one-minute window per host.
``acquire`` waits for a free slot; if the wait would run past ``max_wait_seconds`` (the zone's
time cap) it raises ``DependencyRateLimited`` instead of sleeping. The clock and the sleep
function are constructor inputs, so the window arithmetic can be checked without waiting in
real time.

``MachineRateBudget`` is the narrower second control beside it (robots ruling § 3; plan
S-92): one budget keyed by **service identity**, shared by every host in its group (the
shipped ``arxiv`` budget spans ``export.arxiv.org`` and ``arxiv.org``), with
``min_interval_seconds`` measured **completion → start** and **at most one request in
flight**. Its state is one small lock-guarded file the caller places under the 0700 data
directory: ``O_CREAT|O_RDWR`` (the file itself carries ``0600``), ``flock(LOCK_EX)`` -- read
the last recorded completion, wait while holding the lock until ``now ≥ last + interval``
(a future recorded time is waited out, never shortened: a clock moved backwards makes the
budget slower, never faster), and hold the lock across the flight, releasing it only when
``BudgetLease.complete`` writes the completion time. Holding the flock through the flight is
what makes "one in flight" hold across coroutines, threads and processes, and what measures
the interval from the completion. The protocol implements exactly one flight
(``max_concurrency = 1``); the loader refuses any other value.

The state file is pacing state, not evidence: one fixed-record write under the flock, torn
only by a process death mid-write, re-read leniently (an unparseable record reopens
admission rather than bricking the budget). **Disclosed, not claimed** (amendment 1 § 2.4):
the budget enforces the interval *per machine across processes*. The ToU that motivates it
counts every machine the operator controls; nothing in this package can observe another
host, so running concurrent instances on two machines against the same service breaches
that ToU and is the operator's to avoid.
"""

from __future__ import annotations

import asyncio
import fcntl
import os
import time
from collections import deque
from collections.abc import Awaitable, Callable, Iterable
from typing import Final

from martes.egress.errors import DependencyRateLimited
from martes.egress.rules import normalize_host

__all__ = ["BudgetLease", "WINDOW_SECONDS", "HostRateLimiter", "MachineRateBudget"]

WINDOW_SECONDS: Final = 60.0
# The fixed record format: one completion time, space-padded to this many bytes, written by a
# single ``os.pwrite`` under the flock (ruling § 3.4's "one small file"). 24 bytes holds any
# plausible epoch seconds with six decimal places and room to spare.
_RECORD_BYTES: Final = 24
# The poll interval while another process's flight holds the lock: bounded, never a spin.
_POLL_SECONDS: Final = 0.05


class HostRateLimiter:
    """At most ``per_minute`` admissions per host in any 60-second window."""

    def __init__(
        self,
        per_minute: int,
        *,
        service: str,
        max_wait_seconds: float,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        if isinstance(per_minute, bool) or per_minute < 1:
            raise ValueError("per_minute must be a positive integer")
        self._per_minute = per_minute
        self._service = service
        self._max_wait = max_wait_seconds
        self._clock = clock
        self._sleep = sleep
        self._admitted: dict[str, deque[float]] = {}
        self._lock = asyncio.Lock()

    async def acquire(self, host: str) -> None:
        """Wait for a slot for ``host``, or raise ``DependencyRateLimited``."""
        async with self._lock:
            window = self._admitted.setdefault(host, deque())
            now = self._clock()
            while window and now - window[0] >= WINDOW_SECONDS:
                window.popleft()
            if len(window) >= self._per_minute:
                wait = window[0] + WINDOW_SECONDS - now
                if wait > self._max_wait:
                    raise DependencyRateLimited(self._service, "egress_rate_limit_wait_too_long")
                await self._sleep(wait)
                now = self._clock()
                while window and now - window[0] >= WINDOW_SECONDS:
                    window.popleft()
            window.append(now)


class BudgetLease:
    """One admitted flight of a ``MachineRateBudget`` (ruling § 3.4's held lock).

    The flock stays held from the admission -- which may have slept under it -- until
    ``complete`` records the completion time and releases it; a second ``complete`` is a
    no-op. A consumer must complete it exactly once, in a ``finally``: a lease never
    completed blocks every later admission until the wait cap fires. A process that dies
    without completing releases the lock to the OS and leaves the last written time standing
    (an earlier completion: the conservative value for the next admission).
    """

    def __init__(self, budget: MachineRateBudget, fd: int, admitted_at: float) -> None:
        self.admitted_at = admitted_at  # the start of the request, after any waited-out wait
        self._budget = budget
        self._fd: int | None = fd

    def complete(self) -> None:
        """Record this flight's completion and release the slot (idempotent)."""
        fd, self._fd = self._fd, None
        if fd is None:
            return
        self._budget._release(fd)


class MachineRateBudget:
    """The machine-scoped budget keyed by service identity (plan S-92; ruling § 3).

    ``state_path`` is the one lock-guarded state file, under the 0700 data directory
    (``O_CREAT|O_RDWR``; the file itself is ``0600``). ``hosts`` are the normalized group
    members the budget spans (the shipped file carries both arXiv hosts on one budget). The
    protocol admits exactly one flight -- ``max_concurrency = 1`` is not a parameter. As in
    ``HostRateLimiter``, the clock and sleep function are constructor inputs; the default
    clock is wall time, because the recorded completion must mean the same thing to every
    process on the machine.
    """

    def __init__(
        self,
        *,
        service: str,
        state_path: str,
        hosts: Iterable[str],
        min_interval_seconds: float,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        if not service or not isinstance(service, str):
            raise ValueError("a machine budget names its service")
        if isinstance(min_interval_seconds, bool) or not 0 < min_interval_seconds <= 3600:
            raise ValueError("min_interval_seconds must be in (0, 3600]")
        self._service = service
        # Normalized exact names (the loader already normalized these; a direct construction
        # is held to the same shape, and an empty group is refused).
        self._hosts = frozenset(normalize_host(host) for host in hosts)
        if not self._hosts:
            raise ValueError("a machine budget's group lists at least one host")
        self._path = os.fspath(state_path)
        self._interval = float(min_interval_seconds)
        self._clock = clock
        self._sleep = sleep
        self._in_flight = False

    def covers(self, host: str) -> bool:
        """Whether ``host`` draws on this budget (exact lower-cased name membership)."""
        return host.lower() in self._hosts

    def flight_held(self) -> bool:
        """Whether an in-process flight is open (an outer consumer's lease)."""
        return self._in_flight

    def last_completion(self) -> float | None:
        """The last recorded completion time, or ``None`` when nothing has been recorded."""
        try:
            with open(self._path, "rb") as handle:
                record = handle.read(_RECORD_BYTES)
        except OSError:
            return None  # no state yet: the first admission of the machine
        return _parse_record(record)

    async def acquire(self, *, max_wait_seconds: float) -> BudgetLease:
        """Admit one request, or raise ``DependencyRateLimited``.

        The last recorded completion is waited out in full under the held lock (a future
        recorded time is waited out, never shortened); a required wait past
        ``max_wait_seconds`` -- including the whole wait while another flight holds the
        lock -- raises instead of sleeping past the cap. The returned lease holds the flock
        until ``complete``.
        """
        deadline = self._clock() + max_wait_seconds
        while True:
            fd = os.open(self._path, os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                os.close(fd)  # another flight (possibly in another process) holds the lock
                now = self._clock()
                if now >= deadline:
                    raise DependencyRateLimited(
                        self._service, "egress_rate_limit_wait_too_long"
                    ) from None
                await self._sleep(min(_POLL_SECONDS, deadline - now))
                continue
            try:
                now = self._clock()
                wait = (self.last_completion_of(fd) + self._interval) - now
                if wait > deadline - now:
                    raise DependencyRateLimited(
                        self._service, "egress_rate_limit_wait_too_long"
                    ) from None
                if wait > 0:
                    await self._sleep(wait)
                admitted_at = self._clock()
            except BaseException:
                self._release(fd)
                raise
            self._in_flight = True
            return BudgetLease(self, fd, admitted_at)

    def _release(self, fd: int) -> None:
        """Record the completion time and unlock (``BudgetLease.complete`` lands here)."""
        record = f"{self._clock():.6f}".encode("ascii").ljust(_RECORD_BYTES)
        try:
            os.pwrite(fd, record, 0)
            os.ftruncate(fd, len(record))
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(fd)
            self._in_flight = False

    def last_completion_of(self, fd: int) -> float:
        """The state file's recorded completion as seen through ``fd`` (``0.0`` when none)."""
        record = os.pread(fd, _RECORD_BYTES, 0)
        return _parse_record(record) or 0.0


def _parse_record(record: bytes) -> float | None:
    """The completion time in a state record, or ``None`` when none is recorded.

    A torn record (a process death between truncate and write) reopens admission rather than
    bricking the budget: the flock protocol carries the correctness, the file only remembers
    it from one flight to the next.
    """
    text = record.split(b"\x00")[0].strip()
    if not text:
        return None
    try:
        return float(text)
    except ValueError:
        return None
