"""Progress reports while a run waits (plan S-47; design T-6 wait semantics; B-4).

Every ``progress.interval_seconds`` the run reports its stage, the pending DOIs (zero at M1), the
spend so far and its last event. The report holds closed scalars only, a failing sink never fails
the run, and the default sink is the result channel.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Any

import pytest

from martes.orchestrate.progress import ProgressReport, ProgressTracker, emit_progress
from martes.orchestrate.settings import TriageSettings


def test_a_slow_write_up_is_reported_on_the_interval(world: Any) -> None:
    world.daemon.writeup_delay = 0.3
    reports: list[ProgressReport] = []

    outcome = world.run(progress=reports.append, progress_interval=0.05)

    assert outcome.exit_code == 0
    assert len(reports) >= 2
    assert {r.stage for r in reports} == {"writeup"}
    assert all(r.pending_dois == 0 and r.last_event == "writeup_started" for r in reports)
    # the interpret call is already counted; the write-up call is still to be
    assert all(r.spend_used == pytest.approx(0.00052) for r in reports)
    assert [r.elapsed_seconds for r in reports] == sorted(r.elapsed_seconds for r in reports)
    assert world.canary not in repr(reports)


def test_no_report_is_made_after_the_run_ends(world: Any) -> None:
    reports: list[ProgressReport] = []

    world.run(progress=reports.append, progress_interval=0.05)
    count = len(reports)

    time.sleep(0.15)
    assert len(reports) == count


def test_a_sink_that_fails_never_fails_the_run(
    world: Any, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="martes")
    world.daemon.writeup_delay = 0.2

    def broken(_report: ProgressReport) -> None:
        raise RuntimeError(f"sink down {world.canary}")

    outcome = world.run(progress=broken, progress_interval=0.05)

    assert outcome.exit_code == 0
    failures = [r for r in caplog.records if r.getMessage() == "progress_sink_failed"]
    assert failures
    assert world.canary not in " ".join(
        f"{r.getMessage()} {getattr(r, 'martes_fields', {})} {r.exc_info}" for r in caplog.records
    )


def test_the_default_sink_is_the_result_channel(
    world: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    world.daemon.writeup_delay = 0.2

    world.run(progress=emit_progress, progress_interval=0.05)

    out = capsys.readouterr().out
    lines = [json.loads(line) for line in out.splitlines() if line.strip()]
    assert lines
    assert {line["command"] for line in lines} == {"triage_progress"}
    assert world.canary not in out


def test_the_interval_is_the_configured_one(world: Any) -> None:
    config = world.configured(extra="[progress]\ninterval_seconds = 7\n")

    assert TriageSettings.from_config(config).progress_interval == 7.0


def test_the_tracker_names_the_stage_and_the_last_event() -> None:
    clock = iter([10.0, 12.5, 12.5])
    tracker = ProgressTracker(lambda: 0.25, clock=lambda: next(clock))

    tracker.enter("fetch")
    tracker.note("triage_fetch_ok")
    report = tracker.report()

    assert (report.stage, report.last_event, report.pending_dois) == (
        "fetch",
        "triage_fetch_ok",
        0,
    )
    assert (report.spend_used, report.elapsed_seconds) == (0.25, 2.5)


def test_a_non_positive_interval_is_refused() -> None:
    tracker = ProgressTracker(lambda: 0.0)

    async def use() -> None:
        async with tracker.ticking(0, lambda _r: None):
            pass

    with pytest.raises(ValueError):
        asyncio.run(use())
