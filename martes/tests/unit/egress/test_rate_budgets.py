"""The machine-scoped rate budgets (plan S-92; robots ruling § 3, amendment 1 § 2.4).

Loader surface first: the closed ``martes.egress.rate-budgets/1`` shape, every failure a
named refusal. Then the ``MachineRateBudget`` protocol itself: the flock-guarded state file,
the completion → start interval (the injected clock proves the number -- F-48 limb f), one
flight slot, the deadline that never shortens a future recorded time, and the two-process
protocol (F-48 limb g: two independent processes contending for one service identity on one
shared state file, the second waiting rather than proceeding; an in-process double would
pass while the property the lock file exists for is absent).

The across-machine half of the ToU is unenforceable by the product and is disclosed, not
claimed (``policy/README.md``; the ``ratelimit.py``/``rules.py``/``robots.py`` docstrings
carry the same disclosure).
"""

from __future__ import annotations

import asyncio
import copy
import fcntl
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from martes.egress import (
    DependencyRateLimited,
    EgressPolicyInvalid,
    MachineRateBudget,
    RateBudgets,
    load_package_rate_budgets,
    rate_budgets_from_document,
)

_VALID: dict[str, Any] = {
    "schema": "martes.egress.rate-budgets/1",
    "version": 1,
    "budgets": {
        "arxiv": {
            "hosts": ["export.arxiv.org", "arxiv.org"],
            "min_interval_seconds": 3.0,
            "max_concurrency": 1,
            "scope": "machine",
        }
    },
}

_MARTES_DIR = Path(__file__).resolve().parents[3]


def _doc(**mutations: Any) -> dict[str, Any]:
    document = copy.deepcopy(_VALID)
    for dotted, value in mutations.items():
        target: dict[str, Any] = document
        *path, last = dotted.split("__")
        for key in path:
            target = target[key]
        if value is None:
            del target[last]
        else:
            target[last] = value
    return document


# ------------------------------------------------------------------------------ the loader


def test_the_shipped_budgets_load_and_cover_both_arxiv_hosts() -> None:
    budgets = load_package_rate_budgets()
    budget = budgets.budget_for_service("arxiv")
    assert budget is not None
    assert budget.min_interval_seconds == 3.0
    assert budget.max_concurrency == 1
    # One budget object spans the API host and the PDF host: a per-host split reading is not
    # representable (robots ruling § 3.1 -- the "circumvent rate limits" line).
    assert budgets.budget_for_host("export.arxiv.org") is budget
    assert budgets.budget_for_host("arxiv.org") is budget
    assert budgets.budget_for_host("somehost.test") is None


@pytest.mark.parametrize(
    ("document", "reason"),
    [
        (_doc(schema="martes.egress.rate-budgets/2"), "rate_budgets_header_invalid"),
        (_doc(version=0), "rate_budgets_header_invalid"),
        (_doc(version=True), "rate_budgets_header_invalid"),
        (_doc(budgets=None), "rate_budgets_header_invalid"),
        ({**_VALID, "extra": 1}, "rate_budgets_header_invalid"),
        (_doc(budgets=[]), "rate_budgets_budgets_invalid"),
        ({**_VALID, "budgets": {"arxiv": None}}, "rate_budgets_keys_invalid"),
        (
            _doc(
                **{
                    "budgets__Arxiv": {
                        "hosts": ["a.org"],
                        "min_interval_seconds": 1.0,
                        "max_concurrency": 1,
                        "scope": "machine",
                    }
                }
            ),
            "rate_budgets_service_invalid",
        ),
        (_doc(**{"budgets__arxiv__scope": "site"}), "rate_budgets_scope_unsupported"),
        (
            _doc(**{"budgets__arxiv__max_concurrency": 2}),
            "rate_budgets_max_concurrency_unsupported",
        ),
        (
            _doc(**{"budgets__arxiv__max_concurrency": "1"}),
            "rate_budgets_max_concurrency_unsupported",
        ),
        (_doc(**{"budgets__arxiv__min_interval_seconds": 0}), "rate_budgets_interval_invalid"),
        (_doc(**{"budgets__arxiv__min_interval_seconds": -1.0}), "rate_budgets_interval_invalid"),
        (_doc(**{"budgets__arxiv__min_interval_seconds": "3"}), "rate_budgets_interval_invalid"),
        (_doc(**{"budgets__arxiv__min_interval_seconds": True}), "rate_budgets_interval_invalid"),
        (_doc(**{"budgets__arxiv__min_interval_seconds": 3601}), "rate_budgets_interval_invalid"),
        (_doc(**{"budgets__arxiv__hosts": []}), "rate_budgets_hosts_invalid"),
        (_doc(**{"budgets__arxiv__hosts": [1]}), "rate_budgets_hosts_invalid"),
        (
            _doc(**{"budgets__arxiv__hosts": ["a.org", "a.org"]}),
            "rate_budgets_hosts_invalid",
        ),
        (_doc(**{"budgets__arxiv__hosts": ["203.0.113.7"]}), "rate_budgets_host_invalid"),
        (_doc(**{"budgets__arxiv__hosts": ["a.org."]}), "rate_budgets_host_invalid"),
        (_doc(**{"budgets__arxiv__hosts": [" A.org"]}), "rate_budgets_host_invalid"),
        (
            {
                **_VALID,
                "budgets": {
                    "arxiv": {
                        "hosts": ["a.org"],
                        "min_interval_seconds": 1.0,
                        "max_concurrency": 1,
                        "scope": "machine",
                    },
                    "other": {
                        "hosts": ["a.org"],
                        "min_interval_seconds": 2.0,
                        "max_concurrency": 1,
                        "scope": "machine",
                    },
                },
            },
            "rate_budgets_host_ambiguous",
        ),
    ],
)
def test_a_budget_document_that_asks_for_anything_else_fails_closed(
    document: dict[str, Any], reason: str
) -> None:
    with pytest.raises(EgressPolicyInvalid) as caught:
        rate_budgets_from_document(document)
    assert caught.value.reason_code == reason


def test_an_empty_budget_map_is_valid_and_covers_nothing() -> None:
    document = copy.deepcopy(_VALID)
    document["budgets"] = {}
    budgets = rate_budgets_from_document(document)
    assert isinstance(budgets, RateBudgets)
    assert budgets.budget_for_host("arxiv.org") is None


# ------------------------------------------------------------------------------ the machine budget


class _Clock:
    """An injected clock whose sleep advances it: the interval arithmetic is exact."""

    def __init__(self) -> None:
        self.now = 10_000_000.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        if seconds < 0:
            raise AssertionError("the budget must never sleep a negative wait")
        self.sleeps.append(seconds)
        self.now += seconds


def _budget(tmp_path: Path, clock: _Clock, *, interval: float = 3.0) -> MachineRateBudget:
    return MachineRateBudget(
        service="arxiv",
        state_path=tmp_path / "arxiv.rate",
        hosts={"export.arxiv.org", "arxiv.org"},
        min_interval_seconds=interval,
        clock=clock,
        sleep=clock.sleep,
    )


def test_a_first_admission_waits_nothing_and_a_flight_holds_until_complete(
    tmp_path: Path,
) -> None:
    clock = _Clock()
    budget = _budget(tmp_path, clock)

    async def main() -> None:
        assert budget.last_completion() is None
        lease = await budget.acquire(max_wait_seconds=30.0)
        assert budget.flight_held()  # one in flight: the slot is taken while it runs
        lease.complete()
        assert not budget.flight_held()
        assert budget.last_completion() == clock.now
        assert (tmp_path / "arxiv.rate").stat().st_mode & 0o777 == 0o600

    asyncio.run(main())
    assert clock.sleeps == []  # a fresh machine budget admits immediately


def test_consecutive_flights_are_spaced_completion_to_start(tmp_path: Path) -> None:
    """Limb f, instrument level: second start − first completion ≥ the interval."""
    clock = _Clock()
    budget = _budget(tmp_path, clock)

    async def main() -> tuple[float, float, float]:
        first = await budget.acquire(max_wait_seconds=30.0)
        clock.now += 1.0  # the first request is in flight for a second
        first.complete()
        completed = budget.last_completion()
        assert completed is not None
        second = await budget.acquire(max_wait_seconds=30.0)
        admitted = second.admitted_at
        second.complete()
        return first.admitted_at, completed, admitted

    started, completed, admitted = asyncio.run(main())
    assert clock.sleeps == [3.0]  # the whole interval, measured from the completion
    assert admitted - completed >= 3.0
    assert completed > started


def test_a_wait_past_the_callers_cap_raises_and_records_nothing(tmp_path: Path) -> None:
    clock = _Clock()
    budget = _budget(tmp_path, clock)

    async def main() -> tuple[DependencyRateLimited, float | None]:
        first = await budget.acquire(max_wait_seconds=30.0)
        first.complete()
        with pytest.raises(DependencyRateLimited) as caught:
            await budget.acquire(max_wait_seconds=2.0)
        return caught.value, budget.last_completion()

    error, recorded = asyncio.run(main())
    assert clock.sleeps == []  # the wait-too-long refusal never slept at all
    assert error.service == "arxiv"
    assert error.reason_code == "egress_rate_limit_wait_too_long"
    assert recorded == 10_000_000.0  # the refused admission wrote no time
    assert not budget.flight_held()


def test_a_future_recorded_time_is_waited_out_never_shortened(tmp_path: Path) -> None:
    clock = _Clock()
    budget = _budget(tmp_path, clock)
    path = tmp_path / "arxiv.rate"
    path.write_text(f"{clock.now + 2.0:.6f}", encoding="ascii")

    async def main() -> list[float]:
        near = await budget.acquire(max_wait_seconds=10.0)
        near.complete()  # the two seconds ahead of the clock are waited out in full
        path.write_text(f"{clock.now + 1_000_000.0:.6f}", encoding="ascii")
        with pytest.raises(DependencyRateLimited):
            await budget.acquire(max_wait_seconds=10.0)  # a day ahead cannot fit the cap
        return list(clock.sleeps)

    sleeps = asyncio.run(main())
    assert sleeps == [5.0]  # (future last − now) + interval: waited out, never shortened


def test_a_flight_held_elsewhere_is_polled_and_the_deadline_holds(tmp_path: Path) -> None:
    clock = _Clock()
    budget = _budget(tmp_path, clock)
    path = tmp_path / "arxiv.rate"

    async def main() -> tuple[bool, bool]:
        holder = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(holder, fcntl.LOCK_EX)
        admitted = asyncio.create_task(budget.acquire(max_wait_seconds=30.0))
        refused = asyncio.create_task(budget.acquire(max_wait_seconds=0.3))
        for _ in range(4):  # let both poll while the outer flight holds the lock
            await clock.sleep(0.05)
        fcntl.flock(holder, fcntl.LOCK_UN)
        os.close(holder)
        lease = await admitted
        lease.complete()
        timed_out = False
        try:
            await refused
        except DependencyRateLimited:
            timed_out = True
        return budget.flight_held(), timed_out

    in_flight_after_complete, refused = asyncio.run(main())
    assert (in_flight_after_complete, refused) == (False, True)


def test_a_double_complete_is_a_noop(tmp_path: Path) -> None:
    clock = _Clock()
    budget = _budget(tmp_path, clock)
    path = tmp_path / "arxiv.rate"

    async def main() -> bytes:
        lease = await budget.acquire(max_wait_seconds=30.0)
        lease.complete()
        lease.complete()
        return path.read_bytes()

    assert asyncio.run(main()) == path.read_bytes()


def test_the_budget_covers_exactly_its_hosts(tmp_path: Path) -> None:
    budget = _budget(tmp_path, _Clock())
    assert budget.covers("export.arxiv.org")
    assert budget.covers("arxiv.org")
    assert budget.covers("example.org") is False


def test_a_malformed_budget_value_is_refused_at_construction(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        _budget(tmp_path, _Clock(), interval=0.0)
    with pytest.raises(ValueError):
        MachineRateBudget(
            service="", state_path=tmp_path / "x", hosts={"a.org"}, min_interval_seconds=1.0
        )
    with pytest.raises(ValueError):
        MachineRateBudget(
            service="arxiv",
            state_path=tmp_path / "x",
            hosts={"a.org"},
            min_interval_seconds=0,
        )


# ------------------------------------------------------------------------------ two processes

# The child the two-process limb runs (F-48 limb g): three admissions on the shared state
# file, each marked with its admission and completion wall times, reported as JSON lines.
_CHILD = """
import asyncio, json, sys
from martes.egress.ratelimit import MachineRateBudget

def main() -> int:
    state, report, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
    marks = []

    async def go() -> None:
        budget = MachineRateBudget(service="arxiv", state_path=state,
                                   hosts={"export.arxiv.org"}, min_interval_seconds=0.2)
        for _ in range(count):
            lease = await budget.acquire(max_wait_seconds=30.0)
            started = lease.admitted_at
            lease.complete()
            marks.append({"start": started, "end": budget.last_completion()})

    asyncio.run(go())
    with open(report, "w", encoding="utf-8") as handle:
        for mark in marks:
            handle.write(json.dumps(mark) + "\\n")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
"""


def test_two_processes_on_one_state_file_never_overlap_and_hold_the_interval(
    tmp_path: Path,
) -> None:
    """Limb g, cross-process: two independent processes on one service identity."""
    state = tmp_path / "arxiv.rate"
    env = {**dict(os.environ), "PYTHONPATH": str(_MARTES_DIR / "src")}

    # Both processes start at the same moment, so they genuinely contend for the one budget.
    left_out, right_out = tmp_path / "left.json", tmp_path / "right.json"
    running = [
        subprocess.Popen(  # noqa: S603
            [sys.executable, "-c", _CHILD, str(state), str(report), "3"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env=env,
            cwd=_MARTES_DIR,
        )
        for report in (left_out, right_out)
    ]
    for process in running:
        _, stderr = process.communicate(timeout=60)
        assert process.returncode == 0 and stderr == b""

    marks = sorted(
        [*_run_process_read(left_out), *_run_process_read(right_out)],
        key=lambda mark: float(mark["start"]),
    )
    assert len(marks) == 6 and len({mark["start"] for mark in marks}) == 6
    interval, slop = 0.2, 0.08
    for prior, following in zip(marks, marks[1:], strict=False):
        # The file protocol: no overlap between processes, and the inter-process spacing
        # observed between two independent processes holds the interval (this limb proves
        # the protocol; the injected-clock test proves the number).
        assert float(following["start"]) >= float(prior["end"]) - slop
        assert float(following["start"]) - float(prior["end"]) >= interval - slop


def _run_process_read(report: Path) -> list[dict[str, float]]:
    return [json.loads(line) for line in report.read_text(encoding="utf-8").splitlines()]
