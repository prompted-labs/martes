"""``S-99u``: the three lanes share one run-row failure support (``S-99p`` F1).

The failure-closing rule — close the row for a T-4 tabled exit, leave it ``running`` outside
the table — was written in ``triage``, ``ingest`` and ``research``; ``_package_version`` and
the policy-refused gap constant were likewise copied. ``martes.orchestrate.run_support`` now
holds each once and the lanes import them.

The identity assertions below are the **red-before carrier**: before the extraction no lane
had a module-level ``finish_failed`` / ``package_version`` / ``POLICY_REFUSED_GAP``, so every
one of them raised ``AttributeError``. The behaviour pin proves the shared helper still closes
and leaves the row exactly as the three copies did.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from pathlib import Path

import pytest

import martes.orchestrate.ingest as ingest
import martes.orchestrate.research as research
import martes.orchestrate.run_support as run_support
import martes.orchestrate.triage as triage
from martes.obs.records import format_ts
from martes.orchestrate.errors import SpendCapReached
from martes.state import (
    Database,
    RunStart,
    ensure_runs,
    prepare_data_directory,
    read_run,
    start_run,
)

LANES = (triage, ingest, research)
GAP_LANES = (ingest, research)


@pytest.mark.parametrize("lane", LANES, ids=lambda module: module.__name__.rsplit(".", 1)[-1])
def test_each_lane_exposes_the_shared_failure_helper(lane: object) -> None:
    assert lane.finish_failed is run_support.finish_failed
    assert lane.package_version is run_support.package_version


@pytest.mark.parametrize("lane", GAP_LANES, ids=lambda module: module.__name__.rsplit(".", 1)[-1])
def test_the_policy_refused_gap_is_the_shared_constant(lane: object) -> None:
    assert lane.POLICY_REFUSED_GAP is run_support.POLICY_REFUSED_GAP


@pytest.fixture
def database(tmp_path: Path) -> Iterator[Database]:
    directory = prepare_data_directory(tmp_path / "data")
    database = Database.open(directory)
    ensure_runs(database)
    try:
        yield database
    finally:
        database.close()


def _start(database: Database, run_id: str) -> None:
    start_run(
        database,
        RunStart(
            run_id=run_id,
            mode="triage",
            started_at=format_ts(time.time()),
            request_byte_length=1,
            request_keyed_hash="a" * 64,
            key_id="b" * 16,
        ),
    )


def test_an_exit_outside_the_table_leaves_the_row_running(database: Database) -> None:
    """Exit 70 (any unnamed error) cannot be held by the row: it stays ``running``."""
    _start(database, "s99u0")

    run_support.finish_failed(database, "s99u0", RuntimeError("unclassified"))

    row = read_run(database, "s99u0")
    assert row is not None
    assert row.status == "running"
    assert row.exit_code is None and row.finished_at is None


def test_a_tabled_exit_closes_the_row_with_its_failure_bucket(database: Database) -> None:
    """Exit 7 (the spend cap) is tabled: the row closes ``failed`` with that code."""
    _start(database, "s99u1")

    run_support.finish_failed(database, "s99u1", SpendCapReached())

    row = read_run(database, "s99u1")
    assert row is not None
    assert row.status == "failed"
    assert row.exit_code == 7
