"""S-12b offline tests: the daemon-log observer (CP-U3; CP-D1 items 1 and 3).

The log here is a synthetic file in the test's temporary directory, in the format gin's default
logger writes; the user's ``server.log`` is never read by these tests.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from proving.runner import (
    CanaryEnvironment,
    ExclusiveWindow,
    Interval,
    RunnerRefused,
    count_equality,
)
from proving.sinks import (
    ACCESS_FIELDS,
    CANARY_COUNT,
    DEFAULT_SERVER_LOG,
    CanarySet,
    DaemonLogObserver,
)

OFFSET = timedelta(hours=-5)  # host local time UTC-5, as the daemon writes it
LOCAL = "2026/11/27 - 10:{m:02d}:{s:02d}"
UTC0 = datetime(2026, 11, 27, 15, 0, 0, tzinfo=UTC)


def gin(minute: int, second: int, method: str, path: str, status: int = 200) -> str:
    stamp = LOCAL.format(m=minute, s=second)
    return f'[GIN] {stamp} | {status} |  1.234567ms |       127.0.0.1 | {method:<7} "{path}"\n'


def write_log(tmp_path: Path, extra: str = "") -> Path:
    lines = [
        'time=2026-11-27T09:58:00.000-05:00 level=INFO source=routes.go:1 msg="Listening"\n',
        gin(0, 5, "GET", "/api/tags"),
        gin(0, 10, "POST", "/v1/chat/completions"),
        gin(0, 11, "POST", "/v1/chat/completions"),
        gin(0, 12, "POST", "/api/embed"),
        gin(0, 40, "POST", "/v1/chat/completions?x=1"),
        gin(5, 0, "POST", "/v1/chat/completions"),  # outside the window
        extra,
    ]
    path = tmp_path / "server.log"
    path.write_text("".join(lines))
    return path


def observer(path: Path, approvals: frozenset[str]) -> DaemonLogObserver:
    return DaemonLogObserver(approvals, path=path, utc_offset=OFFSET)


ALL = frozenset({CANARY_COUNT, ACCESS_FIELDS})
WINDOW = ExclusiveWindow(
    "S-19",
    "/v1/chat/completions",
    Interval(UTC0 + timedelta(seconds=10), UTC0 + timedelta(seconds=38)),
)


def test_default_path_is_the_documented_server_log() -> None:
    assert DEFAULT_SERVER_LOG.parts[-3:] == (".ollama", "logs", "server.log")


def test_canary_count_is_a_count_only(tmp_path: Path, canary: CanaryEnvironment) -> None:
    path = write_log(tmp_path, f"level=DEBUG msg=prompt {canary.value('MARTES_MP_KEY')}\n")
    assert observer(path, ALL).canary_count(CanarySet.for_run(canary)) == 1
    (tmp_path / "clean").mkdir()
    clean = write_log(tmp_path / "clean")
    assert observer(clean, ALL).canary_count(CanarySet.for_run(canary)) == 0


def test_limbs_need_their_own_approval(tmp_path: Path, canary: CanaryEnvironment) -> None:
    path = write_log(tmp_path)
    with pytest.raises(RunnerRefused) as caught:
        observer(path, frozenset({ACCESS_FIELDS})).canary_count(CanarySet.for_run(canary))
    assert caught.value.reason_code == "limb_not_approved"
    with pytest.raises(RunnerRefused):
        observer(path, frozenset({CANARY_COUNT})).access_fields(WINDOW.calls)
    with pytest.raises(RunnerRefused):
        DaemonLogObserver(frozenset({"cp_u3_iii"}), path=path)


def test_access_fields_recorded_as_yes_no(tmp_path: Path) -> None:
    report = observer(write_log(tmp_path), ALL).access_fields(WINDOW.bounds(timedelta(seconds=1)))
    assert report.format == "gin_default"
    assert report.access_lines_with_path is True
    assert report.model_field is False
    assert report.timestamp is True and report.resolution_seconds == 1.0
    assert report.timezone == "none_in_line;host_offset=-05:00"
    assert report.covers_window is True


def test_access_line_term_counts_the_path_in_the_window(tmp_path: Path) -> None:
    obs = observer(write_log(tmp_path), ALL)
    bounds = WINDOW.bounds(timedelta(seconds=1))
    term = obs.access_line_term("/v1/chat/completions", bounds)
    assert term.status == "observed" and term.count == 3  # 10:00:10, :11, :40 (query ignored)
    result = count_equality(
        WINDOW,
        zone={"glm-5.3-flash:cloud": 3},
        ledger={"glm-5.3-flash:cloud": 3},
        access=term,
        model_field_present=False,
        resolution=timedelta(seconds=1),
    )
    assert result.mismatch is False
    assert obs.access_line_term("/api/embed", bounds).count == 1


def test_uncovered_or_empty_window_is_unobservable(tmp_path: Path) -> None:
    obs = observer(write_log(tmp_path), ALL)
    early = Interval(UTC0 - timedelta(hours=1), UTC0 - timedelta(minutes=59))
    term = obs.access_line_term("/v1/chat/completions", early)
    assert term.status == "unobservable" and term.reason == "log_does_not_cover_window"
    quiet = Interval(UTC0 + timedelta(minutes=2), UTC0 + timedelta(minutes=3))
    term = obs.access_line_term("/v1/chat/completions", quiet)
    assert term.status == "unobservable" and term.reason == "no_access_lines_in_window"
    assert obs.access_fields(quiet).format is None
