"""Shared assembly for the cases: PT-1 (c)'s count equality, DoD 3 ledger fields, refusal limbs.

**Two sides.** A *leg* (``proving.cases.runner.*``, in the test-runner container) measures what
only the process that made the calls can see, and reports it as JSON data:

* ``WindowMeter`` / ``window_report`` -- terms 1 and 2 of CP-D1 item 3: the ``daemon``-zone
  admitted-request counter as the delta across the window (``martes.obs.counters_snapshot`` before
  and after, ``proving.runner.windows.zone_counts``), the ledger rows of the roles bound to the
  path (``ledger_counts``), and the first-start and last-end UTC times of the calls;
* ``ledger_field_problems`` -- M-1: every ledger row of the window carries the DoD 3 fields
  (prompt id, version and sha256 for chat calls; model id, plus digest for a local role; output
  mode; token counts for a call that returned; duration). Names and counts only.

The **host** then adds term 3, the daemon's access lines for the path, from the daemon log
(``observe_access`` over ``proving.sinks.daemon_log``; CP-U3 (ii), approved by a recorded
decision, still passed explicitly) and assembles the comparison with
``proving.runner.windows.count_equality``
(``equality_from_report``). ``judge_equality`` is the pure judge: it holds only when a real call
left evidence (a non-zero zone counter), every compared term is equal, no off-lane run voided the
window, and every ledger row carries the DoD 3 fields. An access-line term that cannot be
observed is recorded as a weakening (PO-R4-01 (i)), never as a failure; the other terms must
still be equal.

**Bracketed windows** (fixL4; S-17 security ruling 3; the PT-5 verdict's neighbour overlap).
Every observed window is bracketed: ``bracketed_leg_call`` wraps a case's ``LegCall`` so that
each counted leg (``BRACKETED_LEGS``) is preceded and followed by one read-only
``GET /api/version`` from the host (PT-11 (d)'s approved route, ``pt11.host_get``), with a quiet
gap of ``BRACKET_GAP`` (the pinned 2 s margin + the 1 s resolution + 1 s for clock skew) between
each bracket and the leg, and the same gap after any earlier activity of the session. The
send times travel with the leg's report (``report["brackets"]``). ``observe_access`` then counts
the access lines **between the two bracket lines by line position** (``DaemonLogObserver.
bracketed_lines``), never by a padded time window: a neighbouring case's lines fall outside the
brackets by construction. A window with no brackets, a bracket request that did not answer 200,
a bracket line missing from the log, a bracket timestamp inside the widened window
(``[first start - 2 s - r, last end + 2 s + r]``), or another case of the session active between
the brackets (``window_overlapped_by_case``) is ``unobservable`` with that reason, never zero;
the overlap is also a failure of any count equality (``window_overlapped_by_another_case``).

**Record shapes.** ``RunRecord`` refuses a dict key that is not a lowercase snake or dotted name,
and a model tag is not one: per-model figures are therefore lists of ``{model_tag, count}``.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from martes.llm.roles import CHAT_PATH, EMBED_PATH, ROLE_SPECS, SYSTEMONE_PATH
from martes.obs.counters import counters_snapshot
from martes.state import Database
from martes.state.ledger import LlmCallRow, read_llm_calls
from proving.cases.outcome import CaseOutcome, record_limb
from proving.runner.errors import RunnerRefused
from proving.runner.windows import (
    AccessLineTerm,
    CountEquality,
    ExclusiveWindow,
    Interval,
    OffLaneRun,
    count_equality,
    ledger_counts,
    zone_counts,
)
from proving.sinks.daemon_log import ACCESS_FIELDS, DEFAULT_SERVER_LOG, DaemonLogObserver

__all__ = [
    "ALL_COUNTED_PATHS",
    "BRACKETED_LEGS",
    "BRACKET_GAP",
    "access_record",
    "OVERLAP_REASON",
    "bracketed_leg_call",
    "note_activity",
    "observe_report",
    "send_bracket",
    "LegCall",
    "DAEMON_LOG_ENV",
    "DOD3_FIELDS",
    "AccessObservation",
    "WindowMeter",
    "access_zero_failures",
    "record_daemon_capture",
    "call_label",
    "daemon_log_observer",
    "describe_equality",
    "equality_failures",
    "equality_measures",
    "equality_from_report",
    "format_utc",
    "judge_equality",
    "leg_failure",
    "normalise_digest_text",
    "ledger_field_problems",
    "observe_access",
    "parse_utc",
    "per_model_list",
    "remote_row_count",
    "REMOTE_ROLES",
    "window_report",
    "zone_admitted_total",
]

LegCall = Callable[[str, str, Mapping[str, str]], Mapping[str, Any] | None]
"""``(leg, label, args) -> report``: how a case's host side runs one in-container leg. The live
tests bind it to ``LiveHarness.run_leg`` (a one-off test-runner container); the offline
self-tests bind it to a script of constructed, recorded-shape reports."""

ALL_COUNTED_PATHS: Final = (CHAT_PATH, SYSTEMONE_PATH, EMBED_PATH)
DAEMON_LOG_ENV: Final = "MARTES_DAEMON_LOG"
DOD3_FIELDS: Final = (
    "prompt_id",
    "prompt_version",
    "prompt_sha256",
    "model_tag",
    "model_digest",
    "output_mode",
    "tokens",
    "duration_ms",
)
_LEDGER_SLACK: Final = timedelta(seconds=5)


# ------------------------------------------------------------------ time


def format_utc(moment: datetime) -> str:
    """``2026-11-27T10:15:32.123Z`` (UTC, millisecond resolution)."""
    return moment.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_utc(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)


def call_label(path: str, origin: str = "daemon") -> str:
    """The ``calls`` label of real calls observed on ``path`` (``daemon:/api/embed``)."""
    return f"{origin}:{path}"


def normalise_digest_text(value: str) -> str | None:
    """A digest as 64 lowercase hex (an optional ``sha256:`` prefix dropped), else ``None``."""
    text = value.strip().lower().removeprefix("sha256:")
    return text if len(text) == 64 and all(c in "0123456789abcdef" for c in text) else None


def per_model_list(figures: Mapping[str, int]) -> list[dict[str, Any]]:
    """``{tag: n}`` as ``[{model_tag, count}]`` (a tag is not a legal record key)."""
    return [{"model_tag": tag, "count": figures[tag]} for tag in sorted(figures)]


def _from_list(items: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    return {str(i["model_tag"]): int(i["count"]) for i in items}


# ------------------------------------------------------------------ leg side


def leg_failure(report: Mapping[str, Any] | None) -> str | None:
    """Why a leg produced no usable report (``None``: it did), as a failure label."""
    if report is None:
        return "leg_report_missing"
    if "refused" in report:
        return "leg_report_refused"
    if "error_type" in report:
        reason = str(report.get("reason_code") or "leg_raised")
        return "leg_raised_" + "".join(c if c.isalnum() else "_" for c in reason.lower())[:60]
    return None


def ledger_field_problems(rows: Sequence[LlmCallRow]) -> dict[str, int]:
    """DoD 3 fields missing from ``rows``, by field name, with how many rows miss each.

    A chat row needs its prompt id, version and sha256; an embedding row needs the model digest
    (a local role's model id includes it); every row needs a model tag, an output mode and a
    duration; a row that returned (``status: ok``) needs both token counts.
    """
    missing: dict[str, int] = {}

    def miss(name: str) -> None:
        missing[name] = missing.get(name, 0) + 1

    for row in rows:
        if row.call_kind == "chat":
            for name in ("prompt_id", "prompt_version", "prompt_sha256"):
                if not getattr(row, name):
                    miss(name)
        elif not row.model_digest:
            miss("model_digest")
        if not row.model_tag:
            miss("model_tag")
        if not row.output_mode:
            miss("output_mode")
        if row.status == "ok" and (row.input_tokens is None or row.output_tokens is None):
            miss("tokens")
        if row.duration_ms is None:
            miss("duration_ms")
    return missing


@dataclass
class WindowMeter:
    """Measures one window of calls in the process that makes them (see the module docstring).

    ``begin()`` before the first counted call; ``report(...)`` after the last. Nothing else may
    use the counted path in between (the exclusive-window precondition).
    """

    _before: dict[str, Any] | None = None
    _start: datetime | None = None

    def begin(self) -> WindowMeter:
        self._before = counters_snapshot()
        self._start = datetime.now(UTC)
        return self

    def report(self, database: Database, *, run_id: str, path: str) -> dict[str, Any]:
        if self._before is None or self._start is None:
            raise RuntimeError("the window was never begun")
        return window_report(
            self._before,
            counters_snapshot(),
            self._start,
            datetime.now(UTC),
            database,
            run_id=run_id,
            path=path,
        )


def window_report(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
    start: datetime,
    end: datetime,
    database: Database,
    *,
    run_id: str,
    path: str,
) -> dict[str, Any]:
    """Terms 1 and 2 of CP-D1 item 3 for one window, plus the DoD 3 field check (JSON data)."""
    zone = zone_counts(before, after, path)
    bounds = Interval(start - _LEDGER_SLACK, end + _LEDGER_SLACK)
    ledger = ledger_counts(database, run_id=run_id, path=path, bounds=bounds)
    roles = {name for name, spec in ROLE_SPECS.items() if spec.path == path}
    rows = [
        r
        for r in read_llm_calls(database, run_id=run_id)
        if r.role in roles and bounds.contains(parse_utc(r.started_at))
    ]
    return {
        "path": path,
        "started_at": format_utc(start),
        "ended_at": format_utc(end),
        "zone": per_model_list(zone),
        "ledger": per_model_list(ledger),
        "ledger_rows": len(rows),
        "ledger_ok": sum(1 for r in rows if r.status == "ok"),
        "ledger_failed": sum(1 for r in rows if r.status == "failed"),
        "dod3_rows_checked": len(rows),
        "dod3_missing": [
            {"field": name, "rows": count}
            for name, count in sorted(ledger_field_problems(rows).items())
        ],
    }


def zone_admitted_total(before: Mapping[str, Any], after: Mapping[str, Any]) -> int:
    """Admitted ``daemon``-zone requests on any counted path between two snapshots."""
    return sum(sum(zone_counts(before, after, path).values()) for path in ALL_COUNTED_PATHS)


REMOTE_ROLES: Final = tuple(name for name, spec in ROLE_SPECS.items() if spec.locality == "remote")
"""The remote call roles (``martes``, ``helpers``, ``ingestion``); computed from ``ROLE_SPECS``
exactly as ``proving.cases.m1.dod4`` computes its own ``REMOTE_ROLES``."""


def remote_row_count(rows: Iterable[LlmCallRow]) -> int:
    """The number of ``rows`` whose role is a remote role: the one role-filtered count the check
    assets that read a ledger should share, because "remote rows" shipped meaning is the
    locality of the row's role, not the table's row count (``m1/dod4.py`` applies the very same
    filter in ``cloud_call_total``, which stays the convention's home and out of this step's
    scope, unchanged).
    """
    return sum(1 for row in rows if row.role in REMOTE_ROLES)


# ------------------------------------------------------------------ host side: access lines


@dataclass(frozen=True)
class AccessObservation:
    """What the daemon log says about a window, per path, with the PT-11 (d) facts."""

    terms: Mapping[str, AccessLineTerm]
    resolution: timedelta | None
    model_field_present: bool
    brackets: tuple[str, str] | None = None
    """The bracket lines' own UTC timestamps, when both were found."""


def daemon_log_observer(
    environ: Mapping[str, str] | None = None, *, utc_offset: timedelta | None = None
) -> DaemonLogObserver:
    """The access-line observer, approved by a recorded decision and passed explicitly (CP-U3 (ii)).

    The log path is the daemon's default, or ``MARTES_DAEMON_LOG`` when set.
    """
    env = {} if environ is None else environ
    text = env.get(DAEMON_LOG_ENV)
    return DaemonLogObserver(
        frozenset({ACCESS_FIELDS}),
        path=Path(text) if text else DEFAULT_SERVER_LOG,
        utc_offset=utc_offset,
    )


DAEMON_LOG_RESOLUTION: Final = timedelta(seconds=1)
"""The daemon log's timestamp resolution, as PT-11 (d) recorded it live (``gin_default``: one
access line per request with its path, a timestamp with no zone in the line (host offset
applied by the observer), resolution 1 s, no model field; ``RH/proving/PT-11/verdict.md``)."""


BRACKET_GAP: Final = timedelta(seconds=4)
"""The quiet gap between a bracket request and the leg (and after earlier activity): the pinned
2 s margin, the 1 s resolution, and 1 s for the clock difference between host and container."""
OVERLAP_REASON: Final = "window_overlapped_by_case"
BRACKETED_LEGS: Final = frozenset(
    {
        "legs_pt1.window_series",
        "legs_pt5.embed_window",
        "legs_roles.config_start",
        "legs_roles.refusals",
        "legs_roles.correct_traffic",
        "legs_tags.copy_payload",
        "legs_pt2_pt4.transcribe_pages",
    }
)
"""The legs whose window a case observes in the daemon log (count equality or zero capture)."""

_ACTIVITY: list[tuple[str, datetime, datetime]] = []
"""This process's daemon-touching activity, per case: ``(case_id, start, end)`` (UTC)."""


def note_activity(case_id: str, start: datetime, end: datetime) -> None:
    """Record that ``case_id`` was active between ``start`` and ``end`` (the harness calls this
    for every leg and program it runs; ``bracketed_leg_call`` for each bracketed span)."""
    _ACTIVITY.append((case_id, _utc_aware(start), _utc_aware(end)))


def _utc_aware(moment: datetime) -> datetime:
    return moment.astimezone(UTC)


def _overlapping(case_id: str, start: datetime, end: datetime) -> list[str]:
    return sorted({c for c, a, b in _ACTIVITY if c != case_id and a <= end and b >= start})


def send_bracket(
    get: Callable[[int, str], int | None] | None = None,
    *,
    port: int = 11434,
    now: Callable[[], datetime] | None = None,
) -> dict[str, Any]:
    """One read-only ``GET /api/version`` from the host (PT-11 (d)'s route, no credential):
    when it was sent (UTC) and the status (``None``: no answer)."""
    from proving.cases.pt11 import host_get

    send = get or (lambda p, path: host_get(p, path))
    clock = now or (lambda: datetime.now(UTC))
    started = clock()
    status = send(port, "/api/version")
    return {"started_at": format_utc(started), "ended_at": format_utc(clock()), "status": status}


def bracketed_leg_call(
    call: LegCall,
    *,
    case_id: str,
    send: Callable[[], Mapping[str, Any]] = send_bracket,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], datetime] | None = None,
    legs: frozenset[str] = BRACKETED_LEGS,
) -> LegCall:
    """``call`` with every leg in ``legs`` bracketed (see the module docstring)."""
    clock = now or (lambda: datetime.now(UTC))
    gap = BRACKET_GAP.total_seconds()

    def bracketed(leg: str, label: str, args: Mapping[str, str]) -> Mapping[str, Any] | None:
        if leg not in legs:
            return call(leg, label, args)
        latest = max((b for _c, _a, b in _ACTIVITY), default=None)
        if latest is not None:
            wait = gap - (clock() - latest).total_seconds()
            if wait > 0:
                sleep(wait)
        opening = dict(send())
        sleep(gap)
        report = call(leg, label, args)
        sleep(gap)
        closing = dict(send())
        try:
            note_activity(case_id, parse_utc(opening["started_at"]), parse_utc(closing["ended_at"]))
        except (KeyError, TypeError, ValueError):
            pass
        if not isinstance(report, Mapping):
            return report
        return {**report, "brackets": {"case_id": case_id, "open": opening, "close": closing}}

    return bracketed


def _bracket_intervals(
    brackets: Mapping[str, Any] | None,
) -> tuple[str, Interval, Interval] | str:
    """``(case_id, opening, closing)``, or the reason the brackets cannot be used."""
    if not isinstance(brackets, Mapping):
        return "bracket_requests_missing"
    try:
        sends = [brackets["open"], brackets["close"]]
        intervals = [
            Interval(parse_utc(str(b["started_at"])), parse_utc(str(b["ended_at"]))) for b in sends
        ]
    except (KeyError, TypeError, ValueError, RunnerRefused):
        return "bracket_requests_missing"
    if any(b.get("status") != 200 for b in sends):
        return "bracket_request_failed"
    return str(brackets.get("case_id", "")), intervals[0], intervals[1]


def observe_access(
    observer: DaemonLogObserver | None,
    calls: Interval,
    paths: Sequence[str],
    *,
    brackets: Mapping[str, Any] | None,
) -> AccessObservation:
    """The access-line term of each path: the lines between the window's two bracket lines.

    **One rule for every case.** ``r`` is the resolution PT-11 (d) recorded
    (``DAEMON_LOG_RESOLUTION``, 1 s), or a coarser one if the window's own access lines show it.
    The count is by line position between the bracket lines (``DaemonLogObserver.
    bracketed_lines``); each bracket line's timestamp must lie at or outside the widened window
    ``[first start - 2 s - r, last end + 2 s + r]`` (a consistency check). Every way the term
    cannot be established is ``unobservable`` with its reason (see the module docstring), never
    zero: an observer that is ``None`` or a log that cannot be read too.
    """

    def unobservable(reason: str) -> AccessObservation:
        return AccessObservation(
            {p: AccessLineTerm("unobservable", reason=reason) for p in paths}, None, False
        )

    if observer is None:
        return unobservable("daemon_log_unavailable")
    parsed = _bracket_intervals(brackets)
    if isinstance(parsed, str):
        return unobservable(parsed)
    case_id, opening, closing = parsed
    if _overlapping(case_id, opening.start, closing.end):
        return unobservable(OVERLAP_REASON)
    window = ExclusiveWindow("S-00", paths[0] if paths else CHAT_PATH, calls)
    resolution = DAEMON_LOG_RESOLUTION
    try:
        facts = observer.access_fields(window.bounds(resolution))
        if facts.resolution_seconds is not None:
            resolution = max(resolution, timedelta(seconds=facts.resolution_seconds))
        lines = observer.bracketed_lines(paths, opening, closing)
    except OSError:
        return unobservable("daemon_log_unreadable")
    if lines.status != "observed" or lines.open_moment is None or lines.close_moment is None:
        return unobservable(lines.reason or "bracket_lines_missing")
    widened = window.bounds(resolution)
    if lines.open_moment > widened.start or lines.close_moment + resolution < widened.end:
        return unobservable("bracket_inside_widened_window")
    terms = {p: AccessLineTerm("observed", count=lines.counts[p]) for p in paths}
    return AccessObservation(
        terms,
        resolution,
        facts.model_field,
        brackets=(format_utc(lines.open_moment), format_utc(lines.close_moment)),
    )


def access_record(
    access: AccessObservation | None, brackets: Mapping[str, Any] | None = None
) -> dict[str, Any] | None:
    """One window's daemon-side evidence as stored data: each path's term (status, count,
    reason), the bracket lines' UTC timestamps and the bracket requests' own send times and
    statuses (FU-M0-26: F-31 keeps this per limb)."""
    if access is None:
        return None
    sends: dict[str, Any] | None = None
    if isinstance(brackets, Mapping):
        sends = {
            side: {k: brackets[side].get(k) for k in ("started_at", "ended_at", "status")}
            for side in ("open", "close")
            if isinstance(brackets.get(side), Mapping)
        }
    return {
        "terms": [
            {"path": path, "status": t.status, "count": t.count, "reason": t.reason}
            for path, t in sorted(access.terms.items())
        ],
        "bracket_lines": None if access.brackets is None else list(access.brackets),
        "bracket_requests": sends,
    }


def observe_report(
    observer: DaemonLogObserver | None, report: Mapping[str, Any], paths: Sequence[str]
) -> AccessObservation:
    """``observe_access`` over a leg report's own window and brackets."""
    calls = Interval(parse_utc(str(report["started_at"])), parse_utc(str(report["ended_at"])))
    return observe_access(observer, calls, paths, brackets=report.get("brackets"))


# ------------------------------------------------------------------ host side: equality


def equality_from_report(
    step_id: str,
    report: Mapping[str, Any],
    *,
    observer: DaemonLogObserver | None,
    off_lane_runs: Sequence[OffLaneRun] = (),
) -> tuple[CountEquality, AccessObservation]:
    """Assemble CP-D1 item 3's comparison from a leg's window report and the daemon log."""
    path = str(report["path"])
    calls = Interval(parse_utc(str(report["started_at"])), parse_utc(str(report["ended_at"])))
    observation = observe_access(observer, calls, [path], brackets=report.get("brackets"))
    equality = count_equality(
        ExclusiveWindow(step_id, path, calls),
        zone=_from_list(report["zone"]),
        ledger=_from_list(report["ledger"]),
        access=observation.terms[path],
        model_field_present=observation.model_field_present,
        resolution=observation.resolution,
        off_lane_runs=off_lane_runs,
    )
    return equality, observation


def describe_equality(equality: CountEquality) -> dict[str, Any]:
    """``CountEquality.describe()`` in a record-safe shape (per-model figures as lists)."""
    d = equality.describe()
    d["zone_counter"] = {
        "total": equality.zone_total,
        "per_model": per_model_list(equality.zone),
    }
    d["ledger_rows"] = {
        "total": equality.ledger_total,
        "per_model": per_model_list(equality.ledger),
    }
    access = d["access_lines"]
    per_model = equality.access.per_model
    access["per_model"] = None if per_model is None else per_model_list(per_model)
    return d


def equality_failures(
    equality: CountEquality, report: Mapping[str, Any], *, models: Sequence[str] = ()
) -> list[str]:
    """The failure labels of one count-equality window (CP-D1 item 3, extended by M-1).

    Fails on: no real call observed (a zero zone counter); a ledger with no row; any compared
    term unequal (the zone counter against the ledger rows, in total and per model; against the
    access lines when they are observed); a window voided by an off-lane run; a ledger row missing
    a DoD 3 field or not checked; and, when ``models`` names the expected models, a model other
    than those in the zone counter or an expected model never called. An unobservable access-line
    term is a recorded weakening, not a failure.
    """
    failures: list[str] = []
    if equality.zone_total == 0:
        failures.append("no_real_call_observed")
    if equality.ledger_total == 0:
        failures.append("no_ledger_rows")
    if equality.mismatch:
        failures.append("count_equality_mismatch")
        if equality.zone_total != equality.ledger_total or dict(equality.zone) != dict(
            equality.ledger
        ):
            failures.append("zone_counter_differs_from_ledger_rows")
        if equality.access.status == "observed" and equality.access.count != equality.zone_total:
            failures.append("daemon_access_lines_differ_from_zone_counter")
        if (
            equality.access.status == "observed"
            and equality.access.per_model is not None
            and dict(equality.access.per_model) != dict(equality.zone)
        ):
            failures.append("daemon_per_model_differs_from_zone_counter")
    if equality.voided_by:
        failures.append("window_voided_by_off_lane_run")
    if equality.access.status == "unobservable" and equality.access.reason == OVERLAP_REASON:
        failures.append("window_overlapped_by_another_case")
    if report.get("dod3_missing"):
        failures.append("ledger_row_missing_dod3_field")
    if int(report.get("dod3_rows_checked", 0)) != equality.ledger_total:
        failures.append("ledger_rows_not_all_checked")
    if models and set(equality.zone) - set(models):
        failures.append("unexpected_model_in_window")
    if models and not set(models) <= set(equality.zone):
        failures.append("expected_model_not_called")
    return failures


def equality_measures(equality: CountEquality, report: Mapping[str, Any]) -> dict[str, Any]:
    """The record-safe measures of one window (per-model figures as lists)."""
    return {
        "equality": describe_equality(equality),
        "dod3_rows_checked": int(report.get("dod3_rows_checked", 0)),
        "dod3_missing_fields": list(report.get("dod3_missing") or []),
        "ledger_failed_rows": int(report.get("ledger_failed", 0)),
        "weakening": list(equality.weakenings),
    }


def judge_equality(
    case_id: str,
    equality: CountEquality,
    report: Mapping[str, Any],
    *,
    models: Sequence[str] = (),
    extra: Mapping[str, Any] | None = None,
) -> CaseOutcome:
    """The pinned count-equality verdict as a ``CaseOutcome`` (see ``equality_failures``)."""
    measures = equality_measures(equality, report)
    if extra:
        measures.update(extra)
    if equality.access.status == "unobservable":
        # PT-1 (c)'s pin (and "the same equality" / "where observable" of its glm and embedding
        # forms) sanctions this: recorded as unobservable, a weakening; the other terms must hold
        record_limb(
            measures,
            "access_line_term",
            "not_run",
            reason=f"unobservable: {equality.access.reason or 'no reason'}",
            optional=case_id in ACCESS_TERM_OPTIONAL,
        )
    calls = [call_label(equality.path)] if equality.zone_total > 0 else []
    return CaseOutcome.judged(
        case_id,
        calls=calls,
        failures=equality_failures(equality, report, models=models),
        measures=measures,
    )


ACCESS_TERM_OPTIONAL: Final = frozenset({"PT-1.c", "PT-1.c.glm", "PT-1.c.embedding"})
"""Cases whose pin lets the access-line term be unobservable (recorded, a weakening)."""


def record_daemon_capture(
    measures: dict[str, Any],
    accesses: Sequence[AccessObservation | None],
    *,
    paths: Sequence[str] | None = None,
) -> None:
    """Record limb ``daemon_capture``: the daemon-side capture a pin asks for ("capture at the
    daemon", "zero embed bytes are captured at the daemon").

    The capture is the daemon's access lines. Where any window's term is unobservable (no
    observer, no log, no timestamp) the limb is ``not_run`` -- a required limb, so the case is
    ``incomplete``, never a pass on the in-process zone counter alone. Only PT-1 (c)'s own pin
    sanctions an unobservable access-line term as a weakening; it does not use this helper.
    """
    reasons: set[str] = set()
    if not accesses:
        reasons.add("no_window_observed")
    for access in accesses:
        if access is None:
            reasons.add("no_daemon_log_observer")
            continue
        for path, term in access.terms.items():
            if paths is not None and path not in paths:
                continue
            if term.status != "observed":
                reasons.add(term.reason or "unobservable")
    if reasons:
        record_limb(
            measures,
            "daemon_capture",
            "not_run",
            reason="daemon access lines unobservable: " + ",".join(sorted(reasons)),
        )
    else:
        record_limb(measures, "daemon_capture", "recorded")


def access_zero_failures(terms: Mapping[str, AccessLineTerm], *, prefix: str) -> list[str]:
    """Failures for access-line terms that must be zero (refused traffic reaches no daemon).

    An observed non-zero count is a failure. An unobservable term is not one here: the caller
    records it as a weakening (the in-process zone counter still holds the zero).
    """
    if any(t.status == "observed" and t.count for t in terms.values()):
        return [f"{prefix}_daemon_access_lines_nonzero"]
    return []
