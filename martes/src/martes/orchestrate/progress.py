"""Progress while a run waits (design T-6 "Wait semantics"; B-4; plan S-47).

Every ``progress.interval_seconds`` a run reports its stage, the pending DOIs (always 0 at M1: the
database-only run has no research), the spend so far and its last event. The report is a handful
of closed scalars: a stage name, an event name, a count, a spend and an elapsed time. It holds no
request text, query term, candidate or evidence value.

The default sink is the result channel (``martes.obs.emit_result``, command ``triage_progress``):
the only product path to standard output, so nothing here prints. A sink that fails never fails
the run: the failure is one warning line with a fixed reason code, and the ticker keeps going.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Final

from martes.obs import emit_result, get_logger

__all__ = [
    "PROGRESS_COMMAND",
    "ProgressReport",
    "ProgressSink",
    "ProgressTracker",
    "emit_progress",
]

PROGRESS_COMMAND: Final = "triage_progress"
_log = get_logger("martes.orchestrate")


@dataclass(frozen=True)
class ProgressReport:
    """One progress line's facts."""

    stage: str
    pending_dois: int
    spend_used: float
    last_event: str
    elapsed_seconds: float


ProgressSink = Callable[[ProgressReport], None]


def emit_progress(report: ProgressReport) -> None:
    """The default sink: one ``martes.result/1`` line on the result channel."""
    emit_result(
        PROGRESS_COMMAND,
        {
            "stage": report.stage,
            "pending_dois": report.pending_dois,
            "spend_used": round(report.spend_used, 6),
            "last_event": report.last_event,
            "elapsed_seconds": round(report.elapsed_seconds, 1),
        },
    )


class ProgressTracker:
    """The run's stage, last event and spend, reported on an interval while the run is active."""

    def __init__(
        self, spend_used: Callable[[], float], *, clock: Callable[[], float] | None = None
    ):
        self._spend_used = spend_used
        self._clock = clock if clock is not None else time.monotonic
        self._started = self._clock()
        self.stage = "starting"
        self.last_event = "run_started"

    def enter(self, stage: str) -> None:
        self.stage = stage
        self.last_event = f"{stage}_started"

    def note(self, event: str) -> None:
        self.last_event = event

    def report(self) -> ProgressReport:
        return ProgressReport(
            stage=self.stage,
            pending_dois=0,
            spend_used=self._spend_used(),
            last_event=self.last_event,
            elapsed_seconds=self._clock() - self._started,
        )

    @asynccontextmanager
    async def ticking(self, interval: float, sink: ProgressSink) -> AsyncIterator[None]:
        """Report every ``interval`` seconds while the block runs; the ticker is always stopped."""
        if interval <= 0:
            raise ValueError("the progress interval is positive")
        task = asyncio.ensure_future(self._tick(interval, sink))
        try:
            yield
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    async def _tick(self, interval: float, sink: ProgressSink) -> None:
        while True:
            await asyncio.sleep(interval)
            try:
                sink(self.report())
            except Exception:
                _log.warning("progress_sink_failed", reason_code="progress_sink_failed")
