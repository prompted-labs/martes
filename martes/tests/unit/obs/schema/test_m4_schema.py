"""The M4 observability registry as the sink and the counters read it.

The registry's data is pinned in ``test_m4_schema_data.py``. These tests cover the readers the
logging sink and the counter helpers call: the admission set, the forbidden-name check, the
closed counter labels and the error-class map.
"""

from __future__ import annotations

from importlib.resources import files
from typing import Any

import pytest

from martes.obs.counters import (
    event_addenda_events,
    m1_events,
    m2_events,
    m3_counter,
    m3_events,
    m4_counter,
    m4_counters,
    m4_error_type_for_reason,
    m4_event_issues,
    m4_events,
)
from martes.obs.records import BASE_EVENTS, build_record, finalize, is_admitted_event
from martes.obs.schema import parse_json_strict

CREATED = 1_700_000_000.0

EXPECTED_COUNTERS = frozenset(
    {
        "doi_terminal_count",
        "coverage_gap_count",
        "provenance_unresolved_count",
        "claim_unresolved_count",
        "paper_evidence_dropped_count",
        "wait_long_count",
    }
)


def _document(name: str) -> dict[str, Any]:
    text = files("martes.obs.schema").joinpath(name).read_text(encoding="utf-8")
    document: dict[str, Any] = parse_json_strict(text)
    return document


REGISTRY = _document("m4_events.json")
LOG_EVENT_NAMES: tuple[str, ...] = tuple(
    str(row["log_event"]) for row in REGISTRY["events"] if row["log_event"] is not None
)
COUNTER_ROW_NAMES: tuple[str, ...] = tuple(str(row["name"]) for row in REGISTRY["counters"])
FORBIDDEN: tuple[str, ...] = tuple(str(name) for name in REGISTRY["forbidden_field_names"])
LABEL_PAIRS: tuple[tuple[str, str], ...] = tuple(
    (spec.name, label) for spec in m4_counters().values() for label in spec.labels
)


def _line(event: str, level: str, **fields: Any) -> dict[str, Any]:
    """A base record for one event, built the way the sink builds its records."""
    return build_record(
        created=CREATED,
        level=level,  # type: ignore[arg-type]
        component="martes.test",
        event=event,
        fields=fields,
    )


# --- admission: every log event is admitted by the union reader --------------------------------


def test_the_registry_has_seventeen_log_events_and_six_counter_rows() -> None:
    assert len(LOG_EVENT_NAMES) == 17
    assert len(COUNTER_ROW_NAMES) == 6


@pytest.mark.parametrize("name", LOG_EVENT_NAMES)
def test_every_registry_log_event_is_admitted_by_the_union_reader(name: str) -> None:
    assert is_admitted_event(name) is True


def test_the_m4_reader_returns_exactly_the_registry_log_events() -> None:
    assert set(m4_events()) == set(LOG_EVENT_NAMES)


def test_no_m4_log_event_shares_a_name_with_an_earlier_registry() -> None:
    earlier = (
        set(BASE_EVENTS)
        | set(m1_events())
        | set(m2_events())
        | set(m3_events())
        | set(event_addenda_events())
    )
    assert set(LOG_EVENT_NAMES) & earlier == set()


@pytest.mark.parametrize("name", COUNTER_ROW_NAMES)
def test_a_counter_row_name_is_not_admitted_as_a_log_event(name: str) -> None:
    assert is_admitted_event(name) is False


def test_a_well_formed_m4_line_passes_the_sink() -> None:
    before = m3_counter("log_record_invalid_count").total()
    record = finalize(_line("triage_coverage", "info", duration_ms=12.5), CREATED)
    assert record["event"] == "triage_coverage"
    assert m3_counter("log_record_invalid_count").total() == before


def test_an_error_line_must_carry_the_class_of_its_reason() -> None:
    line = _line(
        "triage_coverage",
        "error",
        duration_ms=3.0,
        reason_code="provenance_unresolved",
        error_type="UnclassifiedError",
    )
    assert m4_event_issues(line) == []
    mismatched = {**line, "error_type": "SpendCapReached"}
    assert m4_event_issues(mismatched) == ["error_type: not the class of this reason_code"]


def test_a_level_the_event_does_not_use_is_refused() -> None:
    issues = m4_event_issues(_line("triage_coverage", "debug", duration_ms=1.0))
    assert issues == ["level: not a level of this event"]


def test_a_required_duration_is_refused_when_absent() -> None:
    issues = m4_event_issues(_line("triage_coverage", "info"))
    assert issues == ["duration_ms: required on this line"]


# --- forbidden names: the M4 list is enforced on the line ---------------------------------------


@pytest.mark.parametrize("name", FORBIDDEN)
def test_every_forbidden_name_is_refused_on_an_m4_line(name: str) -> None:
    line = _line("triage_coverage", "info", duration_ms=1.0, **{name: "value"})
    assert m4_event_issues(line) == [f"{name}: forbidden field name"]


def test_a_forbidden_field_is_replaced_by_the_fallback_record_and_counted() -> None:
    before = m3_counter("log_record_invalid_count").total()
    record = finalize(_line("triage_coverage", "info", duration_ms=1.0, question="x"), CREATED)
    assert record["event"] == "log_record_invalid"
    assert m3_counter("log_record_invalid_count").total() == before + 1


def test_the_progress_fields_are_not_forbidden() -> None:
    progress = {"stage", "pending_dois", "spend_used", "last_event", "elapsed_seconds"}
    assert progress.isdisjoint(FORBIDDEN)


def test_origin_run_id_is_a_context_field_on_an_m4_line() -> None:
    line = _line("triage_coverage", "info", duration_ms=1.0, origin_run_id="run_0")
    assert m4_event_issues(line) == []


# --- counters: the closed labels, and the out-of-set mechanism ----------------------------------


def test_the_six_counters_are_registered_by_counter_name() -> None:
    assert set(m4_counters()) == EXPECTED_COUNTERS


def test_an_unregistered_counter_name_raises() -> None:
    with pytest.raises(LookupError):
        m4_counter("not_a_counter_count")


def test_a_label_name_outside_the_row_raises() -> None:
    with pytest.raises(LookupError):
        m4_counter("wait_long_count").add(source="mp")


def test_an_out_of_set_label_value_is_counted_under_other_and_not_raised() -> None:
    counter = m4_counter("wait_long_count")
    before_other = counter.value(reason_code="other")
    before_known = counter.value(reason_code="wait_timeout")
    counter.add(reason_code="a_value_outside_the_set")
    assert counter.value(reason_code="other") == before_other + 1
    assert counter.value(reason_code="wait_timeout") == before_known


def test_a_missing_label_is_counted_under_other() -> None:
    counter = m4_counter("wait_long_count")
    before = counter.value(reason_code="other")
    counter.add()
    assert counter.value(reason_code="other") == before + 1


def test_an_in_set_label_value_is_counted_as_itself() -> None:
    counter = m4_counter("wait_long_count")
    before = counter.value(reason_code="spend_cap_reached")
    counter.add(reason_code="spend_cap_reached")
    assert counter.value(reason_code="spend_cap_reached") == before + 1


@pytest.mark.parametrize("name", ["provenance_unresolved_count", "claim_unresolved_count"])
def test_a_drop_counter_takes_no_label_and_counts_every_drop(name: str) -> None:
    counter = m4_counter(name)
    assert counter.label_names == ()
    before = counter.total()
    counter.add()
    counter.add(2)
    assert counter.total() == before + 3


def test_a_reason_inside_the_referenced_pattern_is_kept_and_one_outside_is_other() -> None:
    counter = m4_counter("paper_evidence_dropped_count")
    before_kept = counter.value(reason_code="an_m3_reason")
    counter.add(reason_code="an_m3_reason")
    assert counter.value(reason_code="an_m3_reason") == before_kept + 1
    before_other = counter.value(reason_code="other")
    counter.add(reason_code="Not A Code")
    assert counter.value(reason_code="other") == before_other + 1


def test_a_quarantined_doi_keeps_its_open_reason_and_other_states_do_not() -> None:
    counter = m4_counter("doi_terminal_count")
    before = counter.value(state="quarantined", reason_code="an_m3_reason")
    counter.add(state="quarantined", reason_code="an_m3_reason")
    assert counter.value(state="quarantined", reason_code="an_m3_reason") == before + 1
    other_before = counter.value(state="published", reason_code="other")
    counter.add(state="published", reason_code="an_m3_reason")
    assert counter.value(state="published", reason_code="other") == other_before + 1


@pytest.mark.parametrize(("counter_name", "label"), LABEL_PAIRS)
def test_every_closed_label_admits_the_reserved_other(counter_name: str, label: str) -> None:
    rule = m4_counters()[counter_name].label_rules[label]
    assert rule.issue("other") is None


# --- the error-class map ------------------------------------------------------------------------


def test_every_m4_failure_reason_carries_one_class() -> None:
    reasons = REGISTRY["vocabularies"]["failure_reason_code"]["values"]
    for code in reasons:
        assert m4_error_type_for_reason(str(code)) is not None
    assert m4_error_type_for_reason("not_a_reason") is None


def test_the_m4_error_map_agrees_with_m1_on_every_shared_reason() -> None:
    m1_map: dict[str, str] = _document("m1_events.json")["error_type_for_reason"]["map"]
    shared = set(m1_map) & set(REGISTRY["error_type_for_reason"]["map"])
    assert shared
    for code in shared:
        assert m4_error_type_for_reason(code) == m1_map[code]
