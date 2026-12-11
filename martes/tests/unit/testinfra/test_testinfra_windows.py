"""S-12b offline tests: exclusive windows (A15, v8) and PT-1 (c)'s three terms (CP-D1 item 3)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from martes.obs import counter, counters_snapshot
from martes.state import Database
from martes.state.ledger import LlmCallRecord, ensure_ledger, record_llm_call
from proving.runner import (
    PRECONDITION,
    AccessLineTerm,
    ExclusiveWindow,
    Interval,
    OffLaneRun,
    RunnerRefused,
    count_equality,
    ledger_counts,
    zone_counts,
)

T0 = datetime(2026, 11, 27, 15, 0, 0, tzinfo=UTC)
CHAT = "/v1/chat/completions"
EMBED = "/api/embed"


def window(path: str = CHAT) -> ExclusiveWindow:
    return ExclusiveWindow("S-18", path, Interval(T0, T0 + timedelta(seconds=30)))


def test_bounds_are_pinned() -> None:
    b = window().bounds(timedelta(seconds=1))
    assert b.start == T0 - timedelta(seconds=3)
    assert b.end == T0 + timedelta(seconds=33)
    assert window().bounds(None).start == T0 - timedelta(seconds=2)


def test_only_counted_paths_and_aware_times() -> None:
    with pytest.raises(RunnerRefused):
        ExclusiveWindow("S-18", "/api/tags", Interval(T0, T0))
    with pytest.raises(RunnerRefused):
        Interval(datetime(2026, 11, 27), datetime(2026, 11, 28))
    with pytest.raises(RunnerRefused):
        Interval(T0, T0 - timedelta(seconds=1))


def test_nonzero_off_lane_run_voids_an_overlapped_window() -> None:
    overlapping = OffLaneRun(
        "S-24", Interval(T0 + timedelta(seconds=31), T0 + timedelta(minutes=5)), {CHAT: 0, EMBED: 1}
    )
    zero = OffLaneRun("S-20", Interval(T0, T0 + timedelta(seconds=10)), {CHAT: 0, EMBED: 0})
    later = OffLaneRun(
        "S-23", Interval(T0 + timedelta(minutes=1), T0 + timedelta(minutes=2)), {CHAT: 3, EMBED: 0}
    )
    assert window().voided_by([overlapping, zero, later], timedelta(seconds=1)) == ("S-24",)
    with pytest.raises(RunnerRefused):
        OffLaneRun("S-24", Interval(T0, T0), {CHAT: 0})


def test_zone_counts_are_the_window_delta_of_the_real_counter() -> None:
    admitted = counter("egress_daemon_admitted_count")
    admitted.add(1, path=CHAT, model_tag="glm-5.3-flash:cloud")
    before = counters_snapshot()
    admitted.add(2, path=CHAT, model_tag="glm-5.3-flash:cloud")
    admitted.add(1, path=CHAT, model_tag="deepseek-v4.1-flash:cloud")
    admitted.add(5, path=EMBED, model_tag="embeddinggemma-2:270m")
    after = counters_snapshot()
    assert zone_counts(before, after, CHAT) == {
        "glm-5.3-flash:cloud": 2,
        "deepseek-v4.1-flash:cloud": 1,
    }
    with pytest.raises(RunnerRefused):
        zone_counts(after, before, EMBED)


def _row(database: Database, *, role: str, tag: str, at: datetime, run_id: str = "p18run") -> None:
    stamp = at.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    chat = role != "embedding"
    record_llm_call(
        database,
        LlmCallRecord(
            started_at=stamp,
            run_id=run_id,
            role=role,
            call_kind="chat" if chat else "embed",
            model_tag=tag,
            model_digest=None if chat else "e" * 64,
            output_mode="tool" if chat else "embedding",
            prompt_id="query_spec" if chat else None,
            prompt_version="1" if chat else None,
            prompt_sha256="f" * 64 if chat else None,
            input_tokens=3,
            output_tokens=2 if chat else 0,
            duration_ms=10.0,
            status="ok",
        ),
    )


def test_ledger_counts_select_run_roles_and_window(database: Database) -> None:
    ensure_ledger(database)
    inside = T0 + timedelta(seconds=5)
    _row(database, role="martes", tag="deepseek-v4.1-flash:cloud", at=inside)
    _row(database, role="helpers", tag="deepseek-v4.1-flash:cloud", at=inside)
    _row(database, role="embedding", tag="embeddinggemma-2:270m", at=inside)
    _row(database, role="martes", tag="deepseek-v4.1-flash:cloud", at=T0 + timedelta(minutes=9))
    _row(database, role="martes", tag="deepseek-v4.1-flash:cloud", at=inside, run_id="other")
    bounds = window().bounds(timedelta(seconds=1))
    assert ledger_counts(database, run_id="p18run", path=CHAT, bounds=bounds) == {
        "deepseek-v4.1-flash:cloud": 2
    }
    assert ledger_counts(database, run_id="p18run", path=EMBED, bounds=bounds) == {
        "embeddinggemma-2:270m": 1
    }


def test_three_equal_terms_no_mismatch() -> None:
    result = count_equality(
        window(),
        zone={"deepseek-v4.1-flash:cloud": 2},
        ledger={"deepseek-v4.1-flash:cloud": 2},
        access=AccessLineTerm("observed", count=2),
        model_field_present=False,
        resolution=timedelta(seconds=1),
    )
    doc = result.describe()
    assert result.mismatch is False
    assert doc["precondition"] == PRECONDITION
    assert doc["per_model_term"] == "martes_internal_consistency"
    assert doc["window"] == {"start": "2026-11-27T14:59:57.000Z", "end": "2026-11-27T15:00:33.000Z"}


@pytest.mark.parametrize(
    ("zone", "ledger", "access"),
    [
        ({"a": 2}, {"a": 2}, 3),  # another client in the window, or a missed count
        ({"a": 2}, {"a": 1}, 2),  # a call without its ledger row
        ({"a": 1, "b": 1}, {"a": 2}, 2),  # totals equal, per model not
    ],
)
def test_any_mismatch_is_recorded(
    zone: dict[str, int], ledger: dict[str, int], access: int
) -> None:
    result = count_equality(
        window(),
        zone=zone,
        ledger=ledger,
        access=AccessLineTerm("observed", count=access),
        model_field_present=False,
        resolution=None,
    )
    assert result.mismatch is True


def test_unobservable_access_term_is_a_weakening_and_others_still_compared() -> None:
    term = AccessLineTerm("unobservable", reason="no_access_lines_in_window")
    ok = count_equality(
        window(EMBED),
        zone={"e": 4},
        ledger={"e": 4},
        access=term,
        model_field_present=True,
        resolution=None,
    )
    assert ok.mismatch is False and ok.weakenings == ("access_line_term_unobservable",)
    assert ok.describe()["per_model_term"] == "daemon_observation"
    bad = count_equality(
        window(EMBED),
        zone={"e": 4},
        ledger={"e": 3},
        access=term,
        model_field_present=True,
        resolution=None,
    )
    assert bad.mismatch is True
    with pytest.raises(RunnerRefused):
        AccessLineTerm("unobservable")
