"""The counter helper: monotonic, labelled, process-wide, thread-safe."""

from __future__ import annotations

import json
import threading
import uuid
from importlib.resources import files

import pytest

from martes.obs import counter, counters_snapshot
from martes.obs.counters import (
    ALERT_INPUT_COUNTERS,
    Counter,
    alert_input_counter,
    counters_delta,
    m1_counter,
    m1_events,
    m1_forbidden_field_names,
    m1_vocabulary,
    series_by,
    series_total,
)


def _name() -> str:
    return "test_" + uuid.uuid4().hex[:12] + "_count"


def test_counter_series_by_labels() -> None:
    c = Counter(_name())
    c.add(zone="daemon", path="/api/embed")
    c.add(2, zone="daemon", path="/api/embed")
    c.add(zone="service")
    assert c.value(zone="daemon", path="/api/embed") == 3
    assert c.value(path="/api/embed", zone="daemon") == 3  # label order does not matter
    assert c.value(zone="service") == 1
    assert c.value(zone="web") == 0
    assert c.total() == 4


def test_counter_is_monotonic_and_typed() -> None:
    c = Counter(_name())
    for bad in (-1, 1.5, True):
        with pytest.raises(ValueError, match="only increases"):
            c.add(bad)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="snake_case"):
        c.add(1, **{"Bad-Label": "x"})
    with pytest.raises(TypeError):
        c.add(zone=1.0)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="snake_case"):
        Counter("Not Snake")


def test_registry_returns_one_instance_per_name_and_snapshots() -> None:
    name = _name()
    assert counter(name) is counter(name)
    counter(name).add(5, zone="daemon")
    assert counters_snapshot()[name] == {(("zone", "daemon"),): 5}


def test_counter_is_thread_safe() -> None:
    c = Counter(_name())

    def work() -> None:
        for _ in range(1000):
            c.add(zone="daemon")

    threads = [threading.Thread(target=work) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert c.value(zone="daemon") == 8000


# --- M1 (plan step S-49): the closed registry counters and snapshot reading -------------------


_REGISTRY = json.loads(
    files("martes.obs.schema").joinpath("m1_events.json").read_text(encoding="utf-8")
)


# S-31h: a counter named other than ``<log_event>_count`` is listed here, with the reason in the
# registry's own text. The two LLM counters keep the ``llm_`` prefix the code already emits.
_COUNTER_NAMES = {
    "gate_pass_refused": "llm_gate_pass_refused_count",
    "classifier_envelope_invalid": "llm_classifier_envelope_invalid_count",
}
# An event with no registry counter. Its count is the alert input ``classifier_unavailable_count``,
# which is outside the registry by design (counters.py, ALERT_INPUT_COUNTERS).
_COUNTERLESS = frozenset({"policy_classifier_unavailable"})


def test_the_registry_has_the_twenty_events_and_every_counter_follows_its_name() -> None:
    events = m1_events()
    assert len(events) == 20
    assert set(events) == {row["log_event"] for row in _REGISTRY["events"]}
    for log_event, event in events.items():
        if log_event in _COUNTERLESS:
            assert event.counter is None, log_event
            continue
        assert event.counter == _COUNTER_NAMES.get(log_event, f"{log_event}_count")
        assert set(event.counter_labels) <= set(event.fields)


def test_every_registry_counter_is_constructible_with_exactly_the_registry_labels() -> None:
    for event in m1_events().values():
        if event.counter is None:
            assert event.log_event in _COUNTERLESS, event.log_event
            continue
        closed = m1_counter(event.counter)
        assert closed.name == event.counter
        assert closed.label_names == event.counter_labels
    assert not set(_labels_of_all_counters()) & m1_forbidden_field_names()


def _labels_of_all_counters() -> list[str]:
    return [label for event in m1_events().values() for label in event.counter_labels]


def test_a_closed_counter_refuses_an_unknown_label_a_value_outside_its_vocabulary_and_a_gap() -> (
    None
):
    closed = m1_counter("policy_classified_count")
    closed.add(outcome="refuse", category="dual_use", disagreement="agree_refuse")
    assert closed.value(outcome="refuse", category="dual_use", disagreement="agree_refuse") >= 1
    for bad in (
        {"outcome": "refuse", "category": "dual_use", "disagreement": "agree_refuse", "query": "t"},
        {"outcome": "refuse", "category": "a made up category", "disagreement": "agree_refuse"},
        {"outcome": "maybe", "category": "allow", "disagreement": "agree_refuse"},
        {"outcome": "admit", "category": 3, "disagreement": "agree_refuse"},
        {"outcome": "admit", "category": "allow", "disagreement": "a made up state"},
        {"category": "allow"},  # outcome is required
        {"outcome": "admit", "category": "allow"},  # disagreement is required (S-86)
    ):
        with pytest.raises(ValueError):
            closed.add(**bad)
    with pytest.raises(ValueError, match="only increases"):
        # Every required label is present, so the counter's own error is the one raised.
        closed.add(-1, outcome="admit", category="allow", disagreement="agree_allow")
    with pytest.raises(LookupError):
        m1_counter("not_a_registry_counter")


def test_a_bool_is_never_a_closed_numeric_value() -> None:
    gate = m1_counter("gate_pass_issued_count")
    gate.add(layers="layer1_and_classifier")
    with pytest.raises(ValueError):
        gate.add(layers=True)
    with pytest.raises(ValueError):
        gate.add(layers="layer1_only")


def test_alert_input_counters_are_closed_too() -> None:
    assert set(ALERT_INPUT_COUNTERS) == {"classifier_unavailable_count", "export_failures_count"}
    # S-86: the classifier-unavailable input carries its closed cause (the add in
    # policy/gate.py::_unavailable names it; without the label the add raised inside the
    # containment and the alert input read zero forever).
    unavailable = alert_input_counter("classifier_unavailable_count")
    for cause in m1_vocabulary("classifier_unavailable_cause"):
        unavailable.add(cause=cause)
    with pytest.raises(ValueError):
        unavailable.add(cause="a made up cause")
    with pytest.raises(ValueError):
        unavailable.add()  # the cause is required
    with pytest.raises(ValueError):
        unavailable.add(request="text")
    failures = alert_input_counter("export_failures_count")
    for reason in m1_vocabulary("export_failure_reason"):
        failures.add(reason_code=reason)
    with pytest.raises(ValueError):
        failures.add(reason_code="the exporter said: boom")
    with pytest.raises(ValueError):
        failures.add()
    with pytest.raises(LookupError):
        alert_input_counter("llm_ledger_rows_count")


def test_counters_delta_and_series_readers() -> None:
    name = _name()
    c = counter(name)
    c.add(zone="daemon", reason_code="a")
    before = counters_snapshot()
    c.add(2, zone="daemon", reason_code="a")
    c.add(zone="service", reason_code="b")
    delta = counters_delta(before, counters_snapshot())
    assert set(delta) == {name}  # counters that did not grow are absent
    assert series_total(delta, name) == 3
    assert series_total(delta, name, zone="daemon") == 2
    assert series_total(delta, name, zone="web") == 0
    assert series_by(delta, name, "zone") == {"daemon": 2, "service": 1}
    assert series_by(delta, name, "zone", reason_code="b") == {"service": 1}
    assert series_by(delta, name, "no_such_label") == {}
    assert series_total(delta, "no_such_counter") == 0
