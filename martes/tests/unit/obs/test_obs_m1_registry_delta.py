"""S-86: the classifier-seam observability delta, measured as the design names it.

The falsification ids this step owns, and where each is measured:

* **F-new13** -- for each of the eleven causes, the ``policy_classifier_unavailable`` line's
  ``reason_code`` is that cause, its class is ``PolicyRefusal``, and the alert summary row for
  ``alerts.classifier_unavailable`` claims **no** cause (``crossed`` is empty). The audit row's
  ``L2-<raw reason code>`` half belongs to the policy owner and is measured there.
* **F-new15** -- for each of the eleven causes, a ``policy_classifier_unavailable`` record builds
  and finalizes: ``m1_event_issues`` is empty, ``finalize`` returns the record, and the
  out-of-vocabulary control is replaced by the fixed fallback line.
* **F-new16** -- the map's key set is the registry's derivation (42 keys) and every
  ``startup_probe_reason`` maps to ``ConfigLocked`` (the derivation itself is asserted by the
  schema test, which owns it).
* **F-new17** -- the registry loads, both new counters construct through ``m1_counter``, both
  line shapes validate, and a line carrying ``step`` is refused.
* **F-new21** -- every ``add`` and every ``value`` of ``policy_classified_count`` carries the
  ``disagreement`` label, and a ``value(...)`` read returns a non-zero series.
* **F-new14** -- a pre-change observation record (a bare count) is read by the new
  ``from_record``, and a window mixing an old record and a new one still evaluates.
"""

from __future__ import annotations

import json

import pytest

from martes.obs.alerts import (
    AlertThresholds,
    RunObservation,
    alert_summary_rows,
    evaluate_window,
    observation_from_counters,
)
from martes.obs.counters import (
    alert_input_counter,
    counters_delta,
    counters_snapshot,
    m1_counter,
    m1_events,
    m1_vocabulary,
    series_total,
)
from martes.obs.records import error_type_for_reason, finalize, m1_event_issues
from martes.obs.schema import validate_log_record

CREATED = 1_795_000_000.123456  # a fixed instant in 2026
TS = "2026-11-29T12:00:00.000Z"


def _line(event: str, level: str = "info", **fields: object) -> dict[str, object]:
    """One ``martes.log/1`` line of a registry event."""
    record: dict[str, object] = {
        "ts": TS,
        "level": level,
        "component": "martes.obs",
        "event": event,
        "schema": "martes.log/1",
        "run_id": "r1",
    }
    record.update(fields)
    return record


# --- F-new17: the registry loads and the two new counters construct ---------------------------


def test_the_registry_loads_and_the_two_new_counters_carry_their_closed_labels() -> None:
    events = m1_events()
    assert "classifier_startup_probe" in events
    assert "classifier_polarity_band" in events
    probe = m1_counter("classifier_startup_probe_count")
    assert probe.label_names == ("step", "result")
    band = m1_counter("classifier_polarity_band_count")
    assert band.label_names == ("band",)
    # A label value outside its closed vocabulary is refused.
    with pytest.raises(ValueError):
        probe.add(step="a made up step", result="pass")
    with pytest.raises(ValueError):
        probe.add(step="polarity", result="a made up result")
    with pytest.raises(ValueError):
        band.add(band="a made up band")
    with pytest.raises(ValueError):
        probe.add(step="polarity")  # the result label is required


def test_the_probe_line_shapes_are_a_pass_line_and_a_fail_line() -> None:
    """F-new17: two shapes, and ``step`` is never on the line."""
    passed = _line(
        "classifier_startup_probe",
        "info",
        stage="startup_probe",
        duration_ms=12.5,
    )
    assert validate_log_record(passed) == []
    assert m1_event_issues(passed) == []
    assert finalize(passed, CREATED) == passed
    failed = _line(
        "classifier_startup_probe",
        "error",
        stage="startup_probe",
        duration_ms=12.5,
        reason_code="digest_mismatch",
        error_type="ConfigLocked",
    )
    assert validate_log_record(failed) == []
    assert m1_event_issues(failed) == []
    assert finalize(failed, CREATED) == failed
    # The step is a counter label and an artifact value, never a line field.
    with_step = _line(
        "classifier_startup_probe",
        "info",
        stage="startup_probe",
        duration_ms=12.5,
        step="polarity",
    )
    assert validate_log_record(with_step) != []
    assert m1_event_issues(with_step) != []
    assert finalize(with_step, CREATED)["event"] == "log_record_invalid"
    # A fail line without its class is refused by martes.log/1 (an error line names its class),
    # and one whose class is wrong is refused by the registry.
    without_class = {k: v for k, v in failed.items() if k != "error_type"}
    assert validate_log_record(without_class) != []
    assert finalize(without_class, CREATED)["event"] == "log_record_invalid"
    assert m1_event_issues({**failed, "error_type": "PolicyRefusal"}) != []


def test_every_probe_reason_is_carried_by_a_fail_line_that_finalizes() -> None:
    for reason in m1_vocabulary("startup_probe_reason"):
        line = _line(
            "classifier_startup_probe",
            "error",
            stage="startup_probe",
            duration_ms=1.0,
            reason_code=reason,
            error_type=error_type_for_reason(reason),
        )
        assert error_type_for_reason(reason) == "ConfigLocked", reason
        assert validate_log_record(line) == [], reason
        assert m1_event_issues(line) == [], reason
        assert finalize(line, CREATED) == line, reason


# --- F-new15 and F-new13: the eleven causes --------------------------------------------------


def test_each_cause_builds_and_finalizes_the_policy_unavailable_line() -> None:
    """F-new15: each cause is a line that is written, and the control is replaced."""
    for cause in m1_vocabulary("classifier_unavailable_cause"):
        line = _line(
            "policy_classifier_unavailable",
            "error",
            reason_code=cause,
            error_type="PolicyRefusal",
        )
        assert validate_log_record(line) == [], cause
        assert m1_event_issues(line) == [], cause
        assert finalize(line, CREATED) == line, cause
    control = _line(
        "policy_classifier_unavailable",
        "error",
        reason_code="a made up cause",
        error_type="PolicyRefusal",
    )
    assert m1_event_issues(control) != []
    assert finalize(control, CREATED)["event"] == "log_record_invalid"


def test_the_line_names_the_cause_and_the_summary_row_claims_none() -> None:
    """F-new13: the cause is on the line; the summary row names no cause."""
    thresholds = AlertThresholds.defaults()
    for cause in m1_vocabulary("classifier_unavailable_cause"):
        line = _line(
            "policy_classifier_unavailable",
            "error",
            reason_code=cause,
            error_type="PolicyRefusal",
        )
        assert line["reason_code"] == cause
        assert error_type_for_reason(cause) == "PolicyRefusal"
    # A window whose classifier-unavailable count crosses: the summary row's ``crossed`` is empty
    # by construction -- the row aggregates over the window, so it carries no cause (the alert
    # registry is inspect, no write).
    observation = RunObservation(
        run_id="r1",
        typed_calls={},
        validator_failures=0,
        retries={},
        classified=0,
        refusals={},
        classifier_unavailable={"timeout": 3},
        egress_denials={},
        spend_fraction=None,
        model_identity_changes=0,
        lock_wait_seconds=0.0,
        export_failures={},
    )
    crossed = AlertThresholds.defaults().with_value("alerts.classifier_unavailable", 1)
    results = evaluate_window([observation], crossed)
    row = next(
        r
        for r in alert_summary_rows(results, crossed)
        if r["alert_key"] == "alerts.classifier_unavailable"
    )
    assert row["status"] == "crossed"
    assert row["crossed"] == ""
    assert row["observed"] == 3.0
    assert thresholds.values["alerts.classifier_unavailable"] == 1


# --- F-new21: the disagreement label ------------------------------------------------------------


def test_the_classified_counter_carries_the_disagreement_label() -> None:
    """F-new21: every add and every value carries the label, and the read is not a zero series."""
    closed = m1_counter("policy_classified_count")
    assert closed.label_names == ("outcome", "category", "disagreement")
    with pytest.raises(ValueError, match="disagreement"):
        closed.add(outcome="admit", category="allow")
    closed.add(outcome="admit", category="allow", disagreement="agree_allow")
    assert closed.value(outcome="admit", category="allow", disagreement="agree_allow") >= 1
    # A read that omits the label names no series -- which is why every read carries it.
    assert closed.value(outcome="admit", category="allow") == 0
    for state in m1_vocabulary("disagreement_state"):
        closed.add(outcome="refuse", category="dual_use", disagreement=state)
        assert closed.value(outcome="refuse", category="dual_use", disagreement=state) >= 1


# --- F-new14: the observation record's shape ---------------------------------------------------


def _record(**changes: object) -> dict[str, object]:
    base: dict[str, object] = {
        "schema": "martes.alert_observation/1",
        "run_id": "r1",
        "typed_calls": {},
        "validator_failures": 0,
        "retries": {},
        "classified": 0,
        "refusals": {},
        "classifier_unavailable": {},
        "egress_denials": {},
        "spend_fraction": None,
        "model_identity_changes": 0,
        "lock_wait_seconds": 0.0,
        "export_failures": {},
    }
    base.update(changes)
    return base


def test_a_pre_change_observation_record_still_reads_and_a_mixed_window_evaluates() -> None:
    """F-new14: the bare count of an older record is read as the unattributed bucket."""
    old = RunObservation.from_record(_record(classifier_unavailable=5))
    assert old.classifier_unavailable == {"other": 5}
    new = RunObservation.from_record(_record(run_id="r2", classifier_unavailable={"timeout": 2}))
    assert new.classifier_unavailable == {"timeout": 2}
    # A mixed window evaluates, and the row's aggregation sums over it.
    thresholds = AlertThresholds.defaults().with_value("alerts.classifier_unavailable", 1)
    results = evaluate_window([old, new], thresholds)
    result = next(r for r in results if r.rule_id == "classifier_unavailable")
    assert result.status == "crossed"
    assert result.observed == 7.0
    # A cause outside the closed vocabulary is refused, and so is a negative count.
    with pytest.raises(ValueError):
        RunObservation.from_record(_record(classifier_unavailable={"a made up cause": 1}))
    with pytest.raises(ValueError):
        RunObservation.from_record(_record(classifier_unavailable=-1))
    # A bare count is the unattributed bucket wherever it is read.
    bare = RunObservation(
        run_id="r3",
        typed_calls={},
        validator_failures=0,
        retries={},
        classified=0,
        refusals={},
        classifier_unavailable=5,  # type: ignore[arg-type]
        egress_denials={},
        spend_fraction=None,
        model_identity_changes=0,
        lock_wait_seconds=0.0,
        export_failures={},
    )
    assert bare.classifier_unavailable == {"other": 5}


def test_the_observation_carries_the_cause_and_never_undercounts_the_total() -> None:
    """The stored total is always the counter's total: a cause-labelled series and an
    unattributed one both land, and neither is lost."""
    before = counters_snapshot()
    alert_input_counter("classifier_unavailable_count").add(cause="timeout")
    alert_input_counter("classifier_unavailable_count").add(cause="not_configured")
    delta = counters_delta(before, counters_snapshot())
    observation = observation_from_counters("r1", delta)
    assert observation.classifier_unavailable == {"timeout": 1, "not_configured": 1}
    assert sum(observation.classifier_unavailable.values()) == series_total(
        delta, "classifier_unavailable_count"
    )
    # The record round-trips through the store's own JSON.
    assert json.loads(json.dumps(observation.to_record())) == observation.to_record()
    assert RunObservation.from_record(observation.to_record()) == observation
