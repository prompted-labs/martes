"""The review's own reading of G-mem as a capacity gate (the change record).

The change re-scopes G-mem from a residency gate to a **capacity** gate: the bar applies at
the ``p1_start`` ``/api/ps`` reading (both models resident together, combined ``size`` within the
bar), the embedding's later eviction during P1 is **recorded, not failed** -- with its time --
and a run that cannot report both figures is ``not_run``, never a pass.

These tests read the **change record's own clauses** off the review's mirror
(``verification.pt10.vpt10_gates``), not off the harness. A mirror that were merely a copy of
the harness would agree with it and prove nothing; one written from the change record is checked
against the change record here, and against the harness separately in
``test_vpt10_gates_agreement.py``.

No text, no model, no daemon: structural records only.
"""

from __future__ import annotations

from verification.pt10 import vpt10_gates as mine
from verification.pt10 import vpt10_planted as planted


def _g_mem(run: planted.Planted) -> mine.IndependentGate:
    return mine.evaluate(run)["G-mem"]


def test_both_models_resident_at_p1_start_within_the_bar_passes() -> None:
    """The change record's pass clause: at P1 start both models are resident together and their
    combined size is within the bar."""
    gate = _g_mem(planted.base_planted())
    assert gate.status == "pass"
    assert gate.passed
    assert gate.figures["resident_at_p1_start"] is True
    assert gate.figures["combined_size_bytes_at_p1_start"] == 6 * planted.GIB
    assert gate.figures["bar_bytes"] == 32 * planted.GIB


def test_the_embedding_s_later_eviction_is_recorded_with_its_time_and_does_not_fail() -> None:
    """The change record's recorded-not-failed clause: the embedding's eviction during P1 lands in
    the record with the time of the reading that observed it, and the gate still passes."""
    run = planted.scenario_g_mem_resident_at_start_evicted_later()
    gate = _g_mem(run)
    assert gate.status == "pass"
    assert gate.passed
    assert gate.figures["embedding_evicted_during_p1"] is True
    observed = gate.figures["eviction_observed_at"]
    assert [entry["phase"] for entry in observed] == ["p1_mid", "p1_end"]
    assert all(isinstance(entry["at"], str) and entry["at"] for entry in observed)


def test_a_run_that_cannot_report_both_figures_at_p1_start_is_not_run_never_a_pass() -> None:
    """The change record's not_run clause: with the ``p1_start`` reading absent the gate refuses
    to certify residency or capacity. This is the shape the earlier mirror got wrong -- it
    passed this reading."""
    gate = _g_mem(planted.scenario_g_mem_missing_p1_start())
    assert gate.status == "not_run"
    assert gate.passed is False
    assert gate.figures["resident_at_p1_start"] is None
    # The figure the bar is read against was never computed, because no reading reported it.
    assert "combined_size_bytes_at_p1_start" not in gate.figures


def test_a_model_absent_at_p1_start_fails() -> None:
    """The change record's still-fails clause: either model absent at P1 start fails, whatever the
    later readings say."""
    gate = _g_mem(planted.scenario_g_mem_absent_at_start())
    assert gate.status == "fail"
    assert gate.passed is False
    assert gate.figures["absent_at_start"] == ["p1_start"]


def test_a_combined_size_over_the_bar_at_p1_start_fails() -> None:
    """The change record's still-fails clause: a combined size above the bar at P1 start fails."""
    gate = _g_mem(planted.scenario_g_mem_over_bar())
    assert gate.status == "fail"
    assert gate.passed is False
    assert gate.figures["over_bar_at_start"] == ["p1_start"]


def test_the_bar_is_read_at_p1_start_so_a_later_over_bar_reading_does_not_fail() -> None:
    """The change record reads the bar at P1 start; a later reading over the bar is not a capacity
    failure. The earlier mirror read the peak over every reading and failed this shape."""
    gate = _g_mem(planted.scenario_g_mem_over_bar_later_only())
    assert gate.status == "pass"
    assert gate.passed
    assert gate.figures["combined_size_bytes_at_p1_start"] == 6 * planted.GIB
    assert gate.figures["over_bar_at_start"] == []


def test_a_classifier_missing_from_a_later_p1_reading_fails() -> None:
    """The eviction tolerance is the embedding's only: a classifier absent from any later P1
    reading is a classifier failure."""
    gate = _g_mem(planted.scenario_g_mem_classifier_missing_later())
    assert gate.status == "fail"
    assert gate.passed is False
    assert gate.figures["classifier_missing_from_ps_phases"] == ["p1_mid"]


def test_not_run_is_never_reported_as_a_pass_in_any_shape() -> None:
    """The change record says ``not_run`` is never a pass. Every reading shape is checked for that
    pairing, so no shape can quietly certify a gate that did not run."""
    shapes = (
        planted.base_planted,
        planted.scenario_g_mem_over_bar,
        planted.scenario_g_mem_resident_at_start_evicted_later,
        planted.scenario_g_mem_missing_p1_start,
        planted.scenario_g_mem_absent_at_start,
        planted.scenario_g_mem_over_bar_later_only,
        planted.scenario_g_mem_classifier_missing_later,
    )
    statuses = set()
    for factory in shapes:
        gate = _g_mem(factory())
        statuses.add(gate.status)
        if gate.status in ("not_run", "fail", "incomplete"):
            assert gate.passed is False, factory
    assert "not_run" in statuses
    assert statuses <= {"pass", "fail", "incomplete", "not_run"}
