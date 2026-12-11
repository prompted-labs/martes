"""S-05: the three report-only signals, checked against two fixtures and a control.

The signals are the three report-only inputs of ``martes.ingest_result/2`` (design B.10.5).
No alert evaluates them in M3: they are a value, not a gauge.

Two fixtures, not one: an implementation that returns a constant, or one that hard-codes the
first fixture's terms, fails the second. Both are read from the closed registry and from the
run's counter delta, so an unregistered term raises instead of reading zero, and the age is
computed over this run's staged rows only (a clean run reports zero, never a lifetime
maximum).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from martes.obs.counters import (
    CountersSnapshot,
    provenance_drop_fraction,
    publish_abandoned_count,
    publish_uncommitted_age_seconds,
    report_only_signals,
)

# Fixture A: three drops over fifteen claimed items.
FIXTURE_A: CountersSnapshot = {
    "provenance_drop_count": {(("reason", "source_missing"),): 3},
    "claimed_items": {(): 10},
    "claimify_atomic_count": {(): 5},
}
# Fixture B: a different pair, with a different denominator and a different numerator.
FIXTURE_B: CountersSnapshot = {
    "provenance_drop_count": {(("reason", "source_unreadable"),): 5},
    "claimed_items": {(): 7},
    "claimify_atomic_count": {(): 3},
}

NOW = datetime(2026, 12, 5, 12, 0, 0, tzinfo=UTC)


def test_fixture_a_the_fraction_is_the_drops_over_the_claimed_items() -> None:
    assert provenance_drop_fraction(FIXTURE_A) == pytest.approx(3 / 15, abs=1e-12)


def test_fixture_b_the_fraction_reads_the_second_pair() -> None:
    """The second fixture fails a constant and fails a hard-coded first pair."""
    assert provenance_drop_fraction(FIXTURE_B) == pytest.approx(5 / 10, abs=1e-12)


def test_the_two_fixtures_have_different_values() -> None:
    assert provenance_drop_fraction(FIXTURE_A) != provenance_drop_fraction(FIXTURE_B)


def test_an_over_reporting_drop_count_fails_the_exact_equality() -> None:
    """A numerator that is too large fails: the fraction is exact, not a bound."""
    over: CountersSnapshot = {
        "provenance_drop_count": {(("reason", "source_missing"),): 4},
        "claimed_items": {(): 10},
        "claimify_atomic_count": {(): 5},
    }
    assert provenance_drop_fraction(over) != pytest.approx(3 / 15, abs=1e-12)


def test_an_unregistered_term_raises() -> None:
    """The terms are resolved through the closed registry first."""
    with pytest.raises(LookupError):
        provenance_drop_fraction(FIXTURE_A, claimed="not_a_registered_counter")
    with pytest.raises(LookupError):
        provenance_drop_fraction(FIXTURE_A, drop="not_a_registered_counter")
    with pytest.raises(LookupError):
        provenance_drop_fraction(FIXTURE_A, atomic="not_a_registered_counter")


def test_a_run_that_claimed_nothing_reports_no_fraction() -> None:
    """The denominator is zero, so the fraction is undefined rather than zero."""
    empty: CountersSnapshot = {"provenance_drop_count": {(): 0}}
    assert provenance_drop_fraction(empty) is None


def test_the_abandoned_count_is_the_counter() -> None:
    delta: CountersSnapshot = {"publish_abandoned_count": {(): 2}}
    assert publish_abandoned_count(delta) == 2
    assert publish_abandoned_count({}) == 0


def test_the_uncommitted_age_is_the_oldest_staged_row_of_this_run() -> None:
    staged = [NOW - timedelta(seconds=30), NOW - timedelta(seconds=90)]
    assert publish_uncommitted_age_seconds(staged, NOW) == 90


def test_a_run_that_staged_nothing_reports_zero() -> None:
    assert publish_uncommitted_age_seconds([], NOW) == 0


def test_the_age_is_clamped_at_zero() -> None:
    """A clock that moves backwards reports zero, never a negative age."""
    staged = [NOW + timedelta(seconds=5)]
    assert publish_uncommitted_age_seconds(staged, NOW) == 0


def test_the_three_signals_are_read_together() -> None:
    staged = [NOW - timedelta(seconds=45)]
    signals = report_only_signals(FIXTURE_A, staged_at=staged, now=NOW)
    assert signals.provenance_drop_fraction == pytest.approx(3 / 15, abs=1e-12)
    assert signals.publish_abandoned_count == 0
    assert signals.publish_uncommitted_age_seconds == 45
