"""Offline self-tests for the shared count-equality assembly (plan S-13; PT-1 (c), M-1).

A real SQLite ledger and the real in-process counter are used; the daemon log is a constructed
file of gin lines. No daemon, no network.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from martes.llm.roles import CHAT_PATH, EMBED_PATH
from martes.obs.counters import counter, counters_snapshot
from martes.state import (
    Database,
    LlmCallRecord,
    ensure_ledger,
    prepare_data_directory,
    read_llm_calls,
    record_llm_call,
)
from proving.cases.counts import (
    DAEMON_LOG_ENV,
    DAEMON_LOG_RESOLUTION,
    REMOTE_ROLES,
    WindowMeter,
    access_zero_failures,
    daemon_log_observer,
    describe_equality,
    equality_from_report,
    format_utc,
    judge_equality,
    ledger_field_problems,
    leg_failure,
    observe_access,
    parse_utc,
    per_model_list,
    remote_row_count,
    window_report,
    zone_admitted_total,
)
from proving.runner.windows import COUNTED_PATHS, AccessLineTerm, Interval, OffLaneRun

TAG = "deepseek-v4.1-flash:cloud"
RUN = "p18abcdef123456"
SHA = "a" * 64
OFFSET = timedelta(0)


@pytest.fixture
def ledger(tmp_path: Path) -> Iterator[Database]:
    db = Database.open(prepare_data_directory(tmp_path / "data"))
    ensure_ledger(db)
    try:
        yield db
    finally:
        db.close()


def chat_row(at: datetime, **over: Any) -> LlmCallRecord:
    base: dict[str, Any] = {
        "started_at": format_utc(at),
        "run_id": RUN,
        "role": "martes",
        "call_kind": "chat",
        "model_tag": TAG,
        "output_mode": "tool",
        "prompt_id": "martes.prompt.write_up",
        "prompt_version": "0.1.0",
        "prompt_sha256": SHA,
        "input_tokens": 10,
        "output_tokens": 5,
        "duration_ms": 100.0,
        "status": "ok",
    }
    return LlmCallRecord(**{**base, **over})


def admit(n: int, *, path: str = CHAT_PATH, tag: str = TAG) -> None:
    counter("egress_daemon_admitted_count").add(n, path=path, model_tag=tag)


def gin(moment: datetime, path: str, method: str = "POST") -> str:
    stamp = moment.strftime("%Y/%m/%d - %H:%M:%S")
    return f'[GIN] {stamp} | 200 | 1.2s | 127.0.0.1 | {method:<4} "{path}"'


def send_at(moment: datetime, status: int | None = 200) -> dict[str, Any]:
    """A bracket request sent 0.2-0.3 s after ``moment`` (its line is stamped ``moment``)."""
    return {
        "started_at": format_utc(moment + timedelta(milliseconds=200)),
        "ended_at": format_utc(moment + timedelta(milliseconds=300)),
        "status": status,
    }


NOW_ = datetime(2026, 11, 27, 10, 15, 0, tzinfo=UTC)
BRACKETS: dict[str, Any] = {
    "case_id": "PT-1.c",
    "open": send_at(NOW_),
    "close": send_at(NOW_ + timedelta(seconds=12)),
}
"""The window's brackets: the calls run 10:15:05 to 10:15:09 (widened 10:15:02 to 10:15:12);
the opening line is stamped 10:15:00, the closing one 10:15:12."""


def log_file(
    tmp_path: Path,
    start: datetime,
    count: int,
    path: str = CHAT_PATH,
    *,
    brackets: bool = True,
    after: int = 0,
) -> Path:
    """A gin log: an old line, the opening bracket line, ``count`` lines on ``path`` from
    ``start``, the closing bracket line, then ``after`` more lines on ``path`` (a neighbour)."""
    lines = [gin(start - timedelta(seconds=30), "/api/tags", "GET")]
    if brackets:
        lines.append(gin(NOW_, "/api/version", "GET"))
    lines += [gin(start + timedelta(seconds=i % 4), path) for i in range(count)]
    if brackets:
        lines.append(gin(NOW_ + timedelta(seconds=12), "/api/version", "GET"))
    lines += [gin(NOW_ + timedelta(seconds=12), path) for _ in range(after)]
    target = tmp_path / "server.log"
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return target


NOW = NOW_
CALLS_START = NOW + timedelta(seconds=5)


def test_time_round_trip_and_per_model_lists() -> None:
    assert parse_utc(format_utc(NOW)) == NOW
    assert per_model_list({"b:cloud": 2, "a:cloud": 1}) == [
        {"model_tag": "a:cloud", "count": 1},
        {"model_tag": "b:cloud", "count": 2},
    ]


def test_window_report_counts_zone_ledger_and_dod3(ledger: Database) -> None:
    meter = WindowMeter().begin()
    admit(3)
    for _ in range(3):
        record_llm_call(ledger, chat_row(datetime.now(UTC)))
    report = meter.report(ledger, run_id=RUN, path=CHAT_PATH)
    assert report["zone"] == [{"model_tag": TAG, "count": 3}]
    assert report["ledger"] == [{"model_tag": TAG, "count": 3}]
    assert report["ledger_rows"] == 3 and report["ledger_ok"] == 3 and report["ledger_failed"] == 0
    assert report["dod3_rows_checked"] == 3 and report["dod3_missing"] == []


def test_window_meter_refuses_an_unbegun_window(ledger: Database) -> None:
    with pytest.raises(RuntimeError):
        WindowMeter().report(ledger, run_id=RUN, path=CHAT_PATH)


def test_window_report_ignores_other_runs_roles_and_times(ledger: Database) -> None:
    before = counters_snapshot()
    admit(1)
    record_llm_call(ledger, chat_row(NOW))
    record_llm_call(ledger, chat_row(NOW, run_id="p18zzzzzzzzzzzz"))
    record_llm_call(ledger, chat_row(NOW - timedelta(hours=1)))
    report = window_report(
        before,
        counters_snapshot(),
        NOW,
        NOW + timedelta(seconds=1),
        ledger,
        run_id=RUN,
        path=CHAT_PATH,
    )
    assert report["ledger_rows"] == 1


def test_ledger_field_problems_name_missing_fields_only(ledger: Database) -> None:
    record_llm_call(ledger, chat_row(NOW))
    row = read_llm_calls(ledger)[0]
    assert ledger_field_problems([row]) == {}
    broken = row.model_construct(
        **{
            **row.model_dump(),
            "prompt_sha256": None,
            "output_mode": "",
            "input_tokens": None,
            "duration_ms": None,
        }
    )
    assert ledger_field_problems([broken]) == {
        "prompt_sha256": 1,
        "output_mode": 1,
        "tokens": 1,
        "duration_ms": 1,
    }
    fields = {**row.model_dump(), "call_kind": "embed", "model_digest": None}
    embedding = row.model_construct(**fields)
    assert ledger_field_problems([embedding]) == {"model_digest": 1}


def test_a_failed_call_is_checked_too(ledger: Database) -> None:
    record_llm_call(
        ledger,
        chat_row(
            NOW,
            status="failed",
            reason_code="typed_output_failed",
            input_tokens=None,
            output_tokens=None,
        ),
    )
    row = read_llm_calls(ledger)[0]
    assert ledger_field_problems([row]) == {}


def test_remote_row_count_counts_remote_roles_only(ledger: Database) -> None:
    """S-70-asset-fix-1 (D-14 rev 8 rider R2): the check assets' "remote rows" count is the
    shipped remote-role filter, never the table's row count. The S-70 boot probe writes local
    ``classifier`` rows into the run's ledger, so the leg's ``remote_rows`` reads 0 on a
    refusing run only when a local row is not counted; a local ``embedding`` row (which the
    rows-minus-classifier sibling formula would count) is not a remote row either."""
    from proving.cases.m1.dod4 import REMOTE_ROLES as DOD4_REMOTE_ROLES
    from proving.cases.m1.dod4 import cloud_call_total

    record_llm_call(ledger, chat_row(NOW))
    record_llm_call(ledger, chat_row(NOW + timedelta(seconds=1), role="helpers"))
    record_llm_call(
        ledger,
        chat_row(
            NOW + timedelta(seconds=2),
            role="classifier",
            call_kind="decision",
            output_mode="decision",
        ),
    )
    record_llm_call(
        ledger,
        chat_row(
            NOW + timedelta(seconds=3),
            role="embedding",
            call_kind="embed",
            output_mode="embedding",
            prompt_id=None,
            prompt_version=None,
            prompt_sha256=None,
            model_digest=SHA,
        ),
    )
    rows = read_llm_calls(ledger, run_id=RUN)
    assert REMOTE_ROLES == DOD4_REMOTE_ROLES
    assert len(rows) == 4  # the table-row formula the leg used before R2 counts all four
    assert remote_row_count(rows) == 2
    before = counters_snapshot()
    after = counters_snapshot()
    assert cloud_call_total(before, after, rows) == remote_row_count(rows) == 2


def report_for(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "path": CHAT_PATH,
        "started_at": format_utc(CALLS_START),
        "ended_at": format_utc(CALLS_START + timedelta(seconds=4)),
        "brackets": BRACKETS,
        "zone": [{"model_tag": TAG, "count": 5}],
        "ledger": [{"model_tag": TAG, "count": 5}],
        "ledger_rows": 5,
        "ledger_ok": 5,
        "ledger_failed": 0,
        "dod3_rows_checked": 5,
        "dod3_missing": [],
        "role": "martes",
        "model_tag": TAG,
    }
    return {**base, **over}


def judged(
    tmp_path: Path,
    report: dict[str, Any],
    *,
    lines: int | None = 5,
    off_lane: tuple[OffLaneRun, ...] = (),
    after: int = 0,
) -> Any:
    observer = None
    if lines is not None:
        log = log_file(tmp_path, CALLS_START, lines, after=after)
        observer = daemon_log_observer({DAEMON_LOG_ENV: str(log)}, utc_offset=OFFSET)
    equality, observation = equality_from_report(
        "S-18", report, observer=observer, off_lane_runs=off_lane
    )
    return judge_equality("PT-1.c", equality, report, models=(TAG,)), equality, observation


def test_equal_terms_hold_with_a_real_call(tmp_path: Path) -> None:
    outcome, equality, observation = judged(tmp_path, report_for())
    assert outcome.status == "holds" and outcome.calls == (f"daemon:{CHAT_PATH}",)
    assert equality.access.status == "observed" and equality.access.count == 5
    assert observation.model_field_present is False
    assert describe_equality(equality)["zone_counter"]["per_model"] == [
        {"model_tag": TAG, "count": 5}
    ]
    assert outcome.measures["weakening"] == []


def test_holds_is_impossible_without_a_real_call(tmp_path: Path) -> None:
    outcome, _, _ = judged(
        tmp_path, report_for(zone=[], ledger=[], ledger_rows=0, dod3_rows_checked=0), lines=0
    )
    assert outcome.status == "fails"
    assert {"no_real_call_observed", "no_ledger_rows"} <= set(outcome.failures)
    assert outcome.calls == ()


def test_every_unequal_term_fails(tmp_path: Path) -> None:
    out, _, _ = judged(
        tmp_path,
        report_for(ledger=[{"model_tag": TAG, "count": 4}], ledger_rows=4, dod3_rows_checked=4),
    )
    assert {"count_equality_mismatch", "zone_counter_differs_from_ledger_rows"} <= set(out.failures)
    out, _, _ = judged(tmp_path, report_for(), lines=6)
    assert "daemon_access_lines_differ_from_zone_counter" in out.failures
    out, _, _ = judged(
        tmp_path,
        report_for(
            zone=[{"model_tag": "other:cloud", "count": 5}],
            ledger=[{"model_tag": "other:cloud", "count": 5}],
        ),
    )
    assert {"unexpected_model_in_window", "expected_model_not_called"} <= set(out.failures)
    assert out.status == "fails"


def test_unobservable_access_is_a_weakening_not_a_failure(tmp_path: Path) -> None:
    outcome, equality, _ = judged(tmp_path, report_for(), lines=None)
    assert outcome.status == "holds"
    assert equality.access.reason == "daemon_log_unavailable"
    assert outcome.measures["weakening"] == ["access_line_term_unobservable"]


def test_a_log_without_the_bracket_lines_is_unobservable_never_zero(tmp_path: Path) -> None:
    """Security ruling 3: a window the log covers but that holds no bracket line proves
    nothing (buffered, rotated, another file): unobservable, never zero."""
    calls = Interval(CALLS_START, CALLS_START + timedelta(seconds=4))
    observer = daemon_log_observer(
        {DAEMON_LOG_ENV: str(log_file(tmp_path, CALLS_START, 0, brackets=False))},
        utc_offset=OFFSET,
    )
    observation = observe_access(observer, calls, [CHAT_PATH], brackets=BRACKETS)
    assert observation.terms[CHAT_PATH] == AccessLineTerm(
        "unobservable", reason="bracket_open_missing"
    )
    missing = daemon_log_observer({DAEMON_LOG_ENV: str(tmp_path / "absent.log")}, utc_offset=OFFSET)
    unreadable = observe_access(missing, calls, [CHAT_PATH], brackets=BRACKETS)
    assert unreadable.terms[CHAT_PATH].reason == "daemon_log_unreadable"


def test_an_off_lane_run_voids_the_window(tmp_path: Path) -> None:
    counts = {p: int(p == CHAT_PATH) for p in COUNTED_PATHS}
    run = OffLaneRun("S-19", Interval(NOW, NOW + timedelta(seconds=2)), counts)
    outcome, equality, _ = judged(tmp_path, report_for(), off_lane=(run,))
    assert equality.voided_by == ("S-19",)
    assert "window_voided_by_off_lane_run" in outcome.failures


def test_missing_dod3_field_fails(tmp_path: Path) -> None:
    outcome, _, _ = judged(tmp_path, report_for(dod3_missing=[{"field": "tokens", "rows": 1}]))
    assert "ledger_row_missing_dod3_field" in outcome.failures


def test_unchecked_ledger_rows_fail(tmp_path: Path) -> None:
    outcome, _, _ = judged(tmp_path, report_for(dod3_rows_checked=3))
    assert "ledger_rows_not_all_checked" in outcome.failures


def test_access_zero_failures_and_zone_totals() -> None:
    zero = {EMBED_PATH: AccessLineTerm("observed", count=0)}
    assert access_zero_failures(zero, prefix="x") == []
    assert access_zero_failures({EMBED_PATH: AccessLineTerm("observed", count=2)}, prefix="x") == [
        "x_daemon_access_lines_nonzero"
    ]
    assert (
        access_zero_failures({EMBED_PATH: AccessLineTerm("unobservable", reason="r")}, prefix="x")
        == []
    )
    before = counters_snapshot()
    admit(2, path=EMBED_PATH, tag="embeddinggemma-2:270m")
    assert zone_admitted_total(before, counters_snapshot()) == 2


def test_leg_failure_labels() -> None:
    assert leg_failure({"ok": True}) is None
    assert leg_failure(None) == "leg_report_missing"
    assert leg_failure({"refused": "canary"}) == "leg_report_refused"
    assert leg_failure({"error_type": "ConfigLocked", "reason_code": "digest_mismatch"}) == (
        "leg_raised_digest_mismatch"
    )
    assert leg_failure({"error_type": "X"}) == "leg_raised_leg_raised"


def test_between_the_brackets_zero_is_a_real_zero_and_a_neighbour_after_is_never_counted(
    tmp_path: Path,
) -> None:
    """PT-5 verdict: a neighbouring case's lines right after the window were counted by the
    padded window (10 for 6). By position they are after the closing bracket line, so never in;
    and with both brackets present, nothing between them is an observed zero."""
    calls = Interval(CALLS_START, CALLS_START + timedelta(seconds=4))
    log = log_file(tmp_path, CALLS_START, 0, EMBED_PATH, after=4)
    observer = daemon_log_observer({DAEMON_LOG_ENV: str(log)}, utc_offset=OFFSET)
    observation = observe_access(observer, calls, [EMBED_PATH], brackets=BRACKETS)
    assert observation.terms[EMBED_PATH] == AccessLineTerm("observed", count=0)
    assert observation.brackets == (format_utc(NOW), format_utc(NOW + timedelta(seconds=12)))
    outcome, equality, _ = judged(tmp_path, report_for(), lines=5, after=4)
    assert equality.access.count == 5 and outcome.status == "holds", outcome.failures


@pytest.mark.parametrize(
    ("brackets", "reason"),
    [
        (None, "bracket_requests_missing"),
        ({"case_id": "PT-1.c", "open": BRACKETS["open"]}, "bracket_requests_missing"),
        (
            {**BRACKETS, "close": send_at(NOW + timedelta(seconds=12), None)},
            "bracket_request_failed",
        ),
        ({**BRACKETS, "open": send_at(NOW, 503)}, "bracket_request_failed"),
        ({**BRACKETS, "close": send_at(NOW + timedelta(seconds=40))}, "bracket_close_missing"),
        ({**BRACKETS, "open": send_at(NOW - timedelta(seconds=40))}, "bracket_open_missing"),
    ],
)
def test_every_way_a_bracket_is_missing_is_unobservable(
    tmp_path: Path, brackets: dict[str, Any] | None, reason: str
) -> None:
    calls = Interval(CALLS_START, CALLS_START + timedelta(seconds=4))
    log = log_file(tmp_path, CALLS_START, 5)
    observer = daemon_log_observer({DAEMON_LOG_ENV: str(log)}, utc_offset=OFFSET)
    observation = observe_access(observer, calls, [CHAT_PATH], brackets=brackets)
    assert observation.terms[CHAT_PATH] == AccessLineTerm("unobservable", reason=reason)
    outcome, _, _ = judged(tmp_path, report_for(brackets=brackets))
    assert outcome.measures["limb.access_line_term"] == "not_run"


@pytest.mark.parametrize(("lead", "observed"), [(2.5, False), (3.5, True)])
def test_the_default_resolution_widens_the_window_the_brackets_must_clear(
    tmp_path: Path, lead: float, observed: bool
) -> None:
    """V14-21 F2 (bracket form): a bracket line must lie at or outside the widened window
    ``[first start - 2 s - r, ...]`` with ``r`` = ``DAEMON_LOG_RESOLUTION`` = 1 s. A bracket
    2.5 s before the first call is inside it (a 0 s default would accept it); 3.5 s before is
    outside it (a 2 s default would refuse it)."""
    assert DAEMON_LOG_RESOLUTION == timedelta(seconds=1)
    start = NOW + timedelta(seconds=lead)
    calls = Interval(start, start + timedelta(milliseconds=200))
    log = tmp_path / "server.log"
    log.write_text(
        "\n".join(
            [
                gin(NOW, "/api/version", "GET"),
                gin(start, EMBED_PATH),
                gin(NOW + timedelta(seconds=12), "/api/version", "GET"),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    observer = daemon_log_observer({DAEMON_LOG_ENV: str(log)}, utc_offset=OFFSET)
    observation = observe_access(observer, calls, [EMBED_PATH], brackets=BRACKETS)
    if observed:
        assert observation.terms[EMBED_PATH] == AccessLineTerm("observed", count=1)
        assert observation.resolution == timedelta(seconds=1)
    else:
        assert observation.terms[EMBED_PATH] == AccessLineTerm(
            "unobservable", reason="bracket_inside_widened_window"
        )


def test_another_case_active_between_the_brackets_fails_the_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from proving.cases import counts

    monkeypatch.setattr(counts, "_ACTIVITY", [])
    counts.note_activity("PT-5.c", NOW + timedelta(seconds=10), NOW + timedelta(seconds=14))
    outcome, equality, _ = judged(tmp_path, report_for())
    assert equality.access.reason == "window_overlapped_by_case"
    assert "window_overlapped_by_another_case" in outcome.failures and outcome.status == "fails"
    counts._ACTIVITY[:] = [("PT-1.c", NOW, NOW + timedelta(seconds=20))]
    outcome, equality, _ = judged(tmp_path, report_for())
    assert equality.access.status == "observed" and outcome.status == "holds"


def test_bracketed_leg_call_sends_both_brackets_around_counted_legs_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from proving.cases import counts

    monkeypatch.setattr(counts, "_ACTIVITY", [])
    events: list[str] = []
    clock = iter(NOW + timedelta(seconds=i) for i in range(100))

    def send() -> dict[str, Any]:
        events.append("bracket")
        return send_at(next(clock))

    def call(leg: str, label: str, args: Any) -> dict[str, Any]:
        events.append(leg)
        return {"leg": leg}

    def sleep(seconds: float) -> None:
        events.append(f"sleep:{seconds:g}")

    wrapped = counts.bracketed_leg_call(
        call, case_id="PT-1.c", send=send, sleep=sleep, now=lambda: NOW + timedelta(seconds=50)
    )
    out = wrapped("legs_pt1.window_series", "w", {})
    assert events == [
        "bracket",
        "sleep:4",
        "legs_pt1.window_series",
        "sleep:4",
        "bracket",
    ]
    assert out is not None and out["leg"] == "legs_pt1.window_series"
    assert set(out["brackets"]) == {"case_id", "open", "close"}
    assert out["brackets"]["case_id"] == "PT-1.c"
    events.clear()
    assert wrapped("legs_pt1.facts", "f", {}) == {"leg": "legs_pt1.facts"}
    assert events == ["legs_pt1.facts"]
    # a quiet gap after the session's last activity before the next opening bracket
    counts._ACTIVITY.append(("PT-5.c", NOW, NOW + timedelta(seconds=49)))
    events.clear()
    wrapped("legs_pt5.embed_window", "e", {})
    assert events[0] == "sleep:3" and events[1] == "bracket"


def test_send_bracket_is_one_read_only_version_request() -> None:
    from proving.cases.counts import send_bracket

    seen: list[tuple[int, str]] = []

    def get(port: int, path: str) -> int:
        seen.append((port, path))
        return 200

    out = send_bracket(get, now=lambda: NOW)
    assert seen == [(11434, "/api/version")]
    assert out == {"started_at": format_utc(NOW), "ended_at": format_utc(NOW), "status": 200}


# ------------------------------------------------- the sink: bracketed_lines (security ruling 3)


def _observer(tmp_path: Path, lines: list[str]) -> Any:
    log = tmp_path / "server.log"
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return daemon_log_observer({DAEMON_LOG_ENV: str(log)}, utc_offset=OFFSET)


OPEN = Interval(NOW + timedelta(milliseconds=200), NOW + timedelta(milliseconds=300))
CLOSE = Interval(NOW + timedelta(seconds=12, milliseconds=200), NOW + timedelta(seconds=12.3))


def test_bracketed_lines_order_by_position_not_timestamp(tmp_path: Path) -> None:
    """Ruling 3 item 4: ties at 1 s resolution are expected; position decides. A line stamped
    before the opening bracket but written after it is in; a line stamped inside the window but
    written after the closing bracket is out."""
    observer = _observer(
        tmp_path,
        [
            gin(NOW + timedelta(seconds=5), EMBED_PATH),  # before the opening line: out
            gin(NOW, "/api/version", "GET"),
            gin(NOW - timedelta(seconds=1), EMBED_PATH),  # stamped earlier, written after: in
            gin(NOW + timedelta(seconds=6), f"{EMBED_PATH}?x=1"),  # query ignored: in
            gin(NOW + timedelta(seconds=6), "/api/version", "GET"),  # not sent then: not a bracket
            gin(NOW + timedelta(seconds=6), CHAT_PATH),
            gin(NOW + timedelta(seconds=12), "/api/version", "GET"),
            gin(NOW + timedelta(seconds=7), EMBED_PATH),  # after the closing line: out
        ],
    )
    lines = observer.bracketed_lines([EMBED_PATH, CHAT_PATH], OPEN, CLOSE)
    assert lines.status == "observed" and lines.counts == {EMBED_PATH: 2, CHAT_PATH: 1}
    assert lines.lines_between == 4
    assert lines.open_moment == NOW and lines.close_moment == NOW + timedelta(seconds=12)


def test_bracketed_lines_need_a_get_on_the_bracket_route_sent_at_that_time(tmp_path: Path) -> None:
    post = _observer(
        tmp_path,
        [gin(NOW, "/api/version", "POST"), gin(NOW + timedelta(seconds=12), "/api/version", "GET")],
    )
    assert post.bracketed_lines([EMBED_PATH], OPEN, CLOSE).reason == "bracket_open_missing"
    early = _observer(
        tmp_path,
        [gin(NOW, "/api/version", "GET"), gin(NOW + timedelta(seconds=11), "/api/version", "GET")],
    )
    assert early.bracketed_lines([EMBED_PATH], OPEN, CLOSE).reason == "bracket_close_missing"
    reversed_order = _observer(
        tmp_path,
        [gin(NOW + timedelta(seconds=12), "/api/version", "GET"), gin(NOW, "/api/version", "GET")],
    )
    assert reversed_order.bracketed_lines([EMBED_PATH], OPEN, CLOSE).reason == (
        "bracket_close_missing"
    )


def test_bracketed_lines_take_the_innermost_bracket_pair(tmp_path: Path) -> None:
    """Two candidate opening lines (a foreign client's version read at the same second): the
    last one before the closing line opens the window, the narrowest pair."""
    observer = _observer(
        tmp_path,
        [
            gin(NOW, "/api/version", "GET"),
            gin(NOW, EMBED_PATH),
            gin(NOW, "/api/version", "GET"),
            gin(NOW + timedelta(seconds=3), EMBED_PATH),
            gin(NOW + timedelta(seconds=12), "/api/version", "GET"),
            gin(NOW + timedelta(seconds=12), EMBED_PATH),
            gin(NOW + timedelta(seconds=12), "/api/version", "GET"),
        ],
    )
    assert observer.bracketed_lines([EMBED_PATH], OPEN, CLOSE).counts == {EMBED_PATH: 1}
