"""Exclusive daemon windows and the PT-1 (c) count equality (CP-D1 item 3; plan A15, v8).

**The window.** A window covers one step's calls on one counted path (S-18: ``/v1``, deepseek;
S-19: ``/v1``, glm-5.3-flash; S-21: ``/api/embed``, the embedding role). Its bounds are pinned:
``[first call start - 2 s - r, last call end + 2 s + r]``, where ``r`` is the daemon log's
timestamp resolution (PT-11 (d)).

**The exclusive-window precondition** is recorded with every result: no other client uses the
counted path in the window; read-only ``GET /api/tags``, ``GET /api/version`` and
``POST /api/show`` from off-daemon-lane engines are allowed. Each off-daemon-lane run records its
own ``daemon``-zone counters for ``/v1/chat/completions`` and ``/api/embed``; a non-zero count
that overlaps a window voids that window's count equality (``ExclusiveWindow.voided_by``), and
the window is re-run.

**The three terms** (``count_equality``):

* the ``daemon``-zone counter for the path (``egress_daemon_admitted_count``, in process,
  as the delta across the window, ``zone_counts``);
* the ledger rows of the roles bound to the path, for the run, started inside the window
  (``ledger_counts``);
* the daemon access lines for the path inside the window (``AccessLineTerm``, from
  ``proving.sinks.daemon_log``), or "unobservable".

Per model, the zone counter must equal the ledger rows; with no model field in the access lines
that term is recorded as martes-internal consistency (PO-R4-01 (ii)). An unobservable access-line
term is recorded as a weakening, to be routed (PO-R4-01 (i)); the other terms must still be
equal. ``mismatch`` is ``True`` when any compared term differs. This module computes and records;
the verifier grades.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from typing import Any, Final, Literal

from martes.llm.roles import CHAT_PATH, EMBED_PATH, ROLE_SPECS
from martes.obs.counters import LabelValue
from martes.state import Database
from martes.state.ledger import read_llm_calls
from proving.runner.errors import RunnerRefused

__all__ = [
    "ADMITTED_COUNTER",
    "COUNTED_PATHS",
    "MARGIN",
    "PRECONDITION",
    "AccessLineTerm",
    "CountEquality",
    "ExclusiveWindow",
    "Interval",
    "OffLaneRun",
    "count_equality",
    "ledger_counts",
    "zone_counts",
]

ADMITTED_COUNTER: Final = "egress_daemon_admitted_count"
COUNTED_PATHS: Final = (CHAT_PATH, EMBED_PATH)
MARGIN: Final = timedelta(seconds=2)
PRECONDITION: Final = (
    "no other client uses the counted path on the daemon in the window; read-only GET /api/tags, "
    "GET /api/version and POST /api/show from off-daemon-lane engines are allowed"
)

Snapshot = Mapping[str, Mapping[tuple[tuple[str, LabelValue], ...], int]]


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise RunnerRefused("timestamp_not_aware")
    return value.astimezone(UTC)


@dataclass(frozen=True)
class Interval:
    """A closed UTC interval."""

    start: datetime
    end: datetime

    def __post_init__(self) -> None:
        object.__setattr__(self, "start", _utc(self.start))
        object.__setattr__(self, "end", _utc(self.end))
        if self.end < self.start:
            raise RunnerRefused("interval_reversed")

    def contains(self, moment: datetime) -> bool:
        return self.start <= _utc(moment) <= self.end

    def overlaps(self, other: Interval) -> bool:
        return self.start <= other.end and other.start <= self.end

    def describe(self) -> dict[str, str]:
        return {"start": _iso(self.start), "end": _iso(self.end)}


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class OffLaneRun:
    """One off-daemon-lane engine run and its own ``daemon``-zone counts per counted path."""

    step_id: str
    interval: Interval
    counts: Mapping[str, int]

    def __post_init__(self) -> None:
        if set(self.counts) != set(COUNTED_PATHS):
            raise RunnerRefused("off_lane_counts_incomplete", self.step_id)
        object.__setattr__(self, "counts", MappingProxyType(dict(self.counts)))

    @property
    def nonzero(self) -> bool:
        return any(v != 0 for v in self.counts.values())


@dataclass(frozen=True)
class ExclusiveWindow:
    """The calls of one daemon-lane step on one counted path."""

    step_id: str
    path: str
    calls: Interval

    def __post_init__(self) -> None:
        if self.path not in COUNTED_PATHS:
            raise RunnerRefused("path_not_counted", self.path)

    def bounds(self, resolution: timedelta | None) -> Interval:
        """``[first start - 2 s - r, last end + 2 s + r]``; ``r`` is 0 when no timestamp."""
        r = resolution if resolution is not None else timedelta(0)
        return Interval(self.calls.start - MARGIN - r, self.calls.end + MARGIN + r)

    def voided_by(
        self, runs: Iterable[OffLaneRun], resolution: timedelta | None
    ) -> tuple[str, ...]:
        """Steps whose non-zero off-lane run overlapped this window (each voids it)."""
        bounds = self.bounds(resolution)
        return tuple(sorted({r.step_id for r in runs if r.nonzero and r.interval.overlaps(bounds)}))


def zone_counts(before: Snapshot, after: Snapshot, path: str) -> dict[str, int]:
    """Per model tag: the admitted ``daemon``-zone requests on ``path`` between two
    ``counters_snapshot()`` values (the counter is monotonic, so the delta is the window's)."""

    def per_model(snapshot: Snapshot) -> dict[str, int]:
        out: dict[str, int] = {}
        for labels, value in snapshot.get(ADMITTED_COUNTER, {}).items():
            named = dict(labels)
            if named.get("path") == path:
                tag = str(named.get("model_tag", "none"))
                out[tag] = out.get(tag, 0) + value
        return out

    start, end = per_model(before), per_model(after)
    delta = {tag: end.get(tag, 0) - start.get(tag, 0) for tag in set(start) | set(end)}
    if any(v < 0 for v in delta.values()):
        raise RunnerRefused("counter_snapshot_order")
    return {tag: v for tag, v in delta.items() if v}


def _parse_ts(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)


def ledger_counts(
    database: Database, *, run_id: str, path: str, bounds: Interval
) -> dict[str, int]:
    """Per model tag: ledger rows of ``run_id`` for the roles bound to ``path``, started in
    ``bounds``."""
    roles = {name for name, spec in ROLE_SPECS.items() if spec.path == path}
    out: dict[str, int] = {}
    for row in read_llm_calls(database, run_id=run_id):
        if row.role in roles and bounds.contains(_parse_ts(row.started_at)):
            out[row.model_tag] = out.get(row.model_tag, 0) + 1
    return out


@dataclass(frozen=True)
class AccessLineTerm:
    """The daemon's access lines for one path in one window, or why it is unobservable."""

    status: Literal["observed", "unobservable"]
    count: int | None = None
    per_model: Mapping[str, int] | None = None
    reason: str | None = None

    def __post_init__(self) -> None:
        if (self.status == "observed") != (self.count is not None) or (
            self.status == "unobservable" and not self.reason
        ):
            raise RunnerRefused("access_line_term_invalid")


@dataclass(frozen=True)
class CountEquality:
    """The recorded PT-1 (c) comparison for one window."""

    step_id: str
    path: str
    bounds: Interval
    zone: Mapping[str, int]
    ledger: Mapping[str, int]
    access: AccessLineTerm
    voided_by: tuple[str, ...]
    per_model_term: Literal["daemon_observation", "martes_internal_consistency"]
    weakenings: tuple[str, ...] = field(default=())

    @property
    def zone_total(self) -> int:
        return sum(self.zone.values())

    @property
    def ledger_total(self) -> int:
        return sum(self.ledger.values())

    @property
    def mismatch(self) -> bool:
        if self.zone_total != self.ledger_total or dict(self.zone) != dict(self.ledger):
            return True
        if self.access.status == "observed":
            if self.access.count != self.zone_total:
                return True
            if self.access.per_model is not None and dict(self.access.per_model) != dict(self.zone):
                return True
        return False

    def describe(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "path": self.path,
            "window": self.bounds.describe(),
            "precondition": PRECONDITION,
            "zone_counter": {
                "total": self.zone_total,
                "per_model": dict(sorted(self.zone.items())),
            },
            "ledger_rows": {
                "total": self.ledger_total,
                "per_model": dict(sorted(self.ledger.items())),
            },
            "access_lines": {
                "status": self.access.status,
                "count": self.access.count,
                "per_model": None
                if self.access.per_model is None
                else dict(sorted(self.access.per_model.items())),
                "reason": self.access.reason,
            },
            "per_model_term": self.per_model_term,
            "voided_by": list(self.voided_by),
            "weakenings": list(self.weakenings),
            "mismatch": self.mismatch,
        }


def count_equality(
    window: ExclusiveWindow,
    *,
    zone: Mapping[str, int],
    ledger: Mapping[str, int],
    access: AccessLineTerm,
    model_field_present: bool,
    resolution: timedelta | None,
    off_lane_runs: Sequence[OffLaneRun] = (),
) -> CountEquality:
    """Assemble the three terms exactly as CP-D1 item 3 pins them."""
    weakenings: list[str] = []
    if access.status == "unobservable":
        weakenings.append("access_line_term_unobservable")
    return CountEquality(
        step_id=window.step_id,
        path=window.path,
        bounds=window.bounds(resolution),
        zone=MappingProxyType(dict(zone)),
        ledger=MappingProxyType(dict(ledger)),
        access=access,
        voided_by=window.voided_by(off_lane_runs, resolution),
        per_model_term="daemon_observation"
        if model_field_present
        else "martes_internal_consistency",
        weakenings=tuple(weakenings),
    )
