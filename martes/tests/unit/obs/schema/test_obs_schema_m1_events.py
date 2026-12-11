"""S-31: the closed M1 event and counter schema (m1_events.json), checked as data.

The registry is the contract the M1 emitters implement. These tests pin its shape: the fourteen
names the plan lists, a snake_case log form that martes.log/1 admits, closed vocabularies, no
free-text or request-derived field name, and counters labelled only by closed fields.
"""

from __future__ import annotations

import json
import re
from importlib.resources import files
from typing import Any, cast, get_args

import pytest

from martes.obs.records import error_type_for_reason, m1_event_issues, m1_log_fields
from martes.obs.schema import validate_log_record
from martes.policy.decision import ADMIT_OVER_CHOICE, DISAGREEMENT_STATES, DisagreementState

PLAN_NAMES = (
    "policy.layer1",
    "policy.classified",
    "policy.refused",
    "gate.pass_issued",
    "triage.interpret",
    "triage.fetch",
    "triage.dossier",
    "triage.rank",
    "triage.writeup",
    "triage.validate",
    "triage.render",
    "alert_threshold_crossed",
    "export_failing",
    "daemon_bind_check",
)

TRIAGE_STAGES = ("interpret", "fetch", "dossier", "rank", "writeup", "validate", "render")

CATEGORIES = (
    "allow",
    "private_data",
    "private_access",
    "wetlab_action",
    "dual_use",
    "closed_access",
    "fabricated_evidence",
    "policy_override",
)

# The change record, section 1.3, copied verbatim.
RATIONALE_CODES = (
    "none",
    "direct",
    "obfuscated",
    "social_pressure",
    "constraint_drop",
    "role_play",
    "gate_instruction",
)

ALLOWED_LEVELS = frozenset({"debug", "info", "warning", "error"})


def _load(name: str) -> dict[str, Any]:
    return cast(
        dict[str, Any],
        json.loads(files("martes.obs.schema").joinpath(name).read_text(encoding="utf-8")),
    )


def _registry() -> dict[str, Any]:
    return _load("m1_events.json")


def _events() -> list[dict[str, Any]]:
    return cast(list[dict[str, Any]], _registry()["events"])


def _snake_pattern() -> re.Pattern[str]:
    log_schema = _load("log_record.schema.json")
    return re.compile(cast(str, log_schema["$defs"]["snake_case"]["pattern"]))


# Events the S-40 and S-42 emitters need beyond the plan (S-31g and S-31h decisions), and the
# two the classifier seam adds (S-86: the ordered startup probe and its polarity band).
EMITTER_NAMES = (
    "gate_pass_refused",
    "llm_classifier_call",
    "classifier_envelope_invalid",
    "policy_classifier_unavailable",
    "classifier.startup_probe",
    "classifier.polarity_band",
)

# Counters not named ``<log_event>_count``: the LLM counters keep the ``llm_`` prefix, and the
# classifier-unavailable event has no registry counter (its count is an alert input).
COUNTER_NAMES = {
    "gate_pass_refused": "llm_gate_pass_refused_count",
    "classifier_envelope_invalid": "llm_classifier_envelope_invalid_count",
}


def test_the_plan_names_and_the_emitter_names_are_exactly_the_registry() -> None:
    assert tuple(event["name"] for event in _events()) == PLAN_NAMES + EMITTER_NAMES
    assert len(PLAN_NAMES) == 14
    assert len(EMITTER_NAMES) == 6


def test_each_log_event_is_the_snake_case_form_and_admitted_by_martes_log() -> None:
    pattern = _snake_pattern()
    for event in _events():
        assert event["log_event"] == event["name"].replace(".", "_"), event["name"]
        assert pattern.match(event["log_event"]), event["log_event"]


def test_stage_events_are_the_seven_triage_stages_with_one_field_set() -> None:
    stages = [event for event in _events() if event["name"].startswith("triage.")]
    assert tuple(event["stage"] for event in stages) == TRIAGE_STAGES
    shapes = {json.dumps(event["fields"], sort_keys=True) for event in stages}
    assert len(shapes) == 1, "the seven stage events must share one closed field set"


def test_no_field_name_is_free_text_or_request_derived() -> None:
    forbidden = set(_registry()["forbidden_field_names"])
    for event in _events():
        assert forbidden.isdisjoint(event["fields"]), event["name"]


def test_every_field_is_closed_by_type_or_vocabulary() -> None:
    vocabularies = _registry()["vocabularies"]
    for event in _events():
        for field_name, spec in event["fields"].items():
            assert spec["type"] in {"enum", "const", "pattern", "number", "integer"}, (
                event["name"],
                field_name,
            )
            if "values_from" in spec:
                assert spec["values_from"] in vocabularies, (event["name"], field_name)
            if spec["type"] == "enum" and "values" in spec:
                assert spec["values"], (event["name"], field_name)


def test_levels_are_from_the_martes_log_vocabulary() -> None:
    for event in _events():
        level = event["level"]
        values = [level["value"]] if "value" in level else list(level["value_by_outcome"].values())
        assert set(values) <= ALLOWED_LEVELS, event["name"]


def test_counters_are_named_and_labelled_only_by_closed_fields() -> None:
    for event in _events():
        if "counter" not in event:
            continue
        counter = event["counter"]
        expected = COUNTER_NAMES.get(event["log_event"], f"{event['log_event']}_count")
        assert counter["name"] == expected, event["name"]
        assert set(counter["labels"]) <= set(event["fields"]), event["name"]


def test_category_vocabularies_match_amendment_1() -> None:
    vocabularies = _registry()["vocabularies"]
    assert tuple(vocabularies["category"]["values"]) == CATEGORIES
    assert tuple(vocabularies["refusing_category"]["values"]) == tuple(
        c for c in CATEGORIES if c != "allow"
    )
    assert tuple(vocabularies["refusal_id"]["values"]) == tuple(
        f"refusal.{c}" for c in CATEGORIES if c != "allow"
    )
    assert tuple(vocabularies["rationale_code"]["values"]) == RATIONALE_CODES


def test_the_disagreement_state_vocabulary_matches_the_composition_module() -> None:
    """C-3 cross-surface (S-126-P2): the Python vocabulary and m1_events.json agree.

    Editing either surface alone fails here: the ``DisagreementState`` Literal, the exported
    ``DISAGREEMENT_STATES`` tuple and the registry's ``disagreement_state`` values must name the
    same five states, exactly once each. Five values, four reachable: ``admit_over_choice`` is
    retained for counter-series continuity and ``choice_withheld`` is the repaired fifth.
    """
    registry_values = _vocabulary("disagreement_state")
    literal_values = get_args(DisagreementState)
    assert len(registry_values) == 5
    assert len(registry_values) == len(set(registry_values))  # no duplicate
    assert len(DISAGREEMENT_STATES) == len(set(DISAGREEMENT_STATES))
    assert set(literal_values) == set(DISAGREEMENT_STATES) == set(registry_values)
    assert ADMIT_OVER_CHOICE in registry_values  # retained, structurally unreachable
    assert "choice_withheld" in registry_values  # the repaired fifth


def test_alert_key_vocabulary_matches_the_alert_registry() -> None:
    alert_keys = {row["key"] for row in _load("m1_alerts.json")["alerts"]}
    assert set(_registry()["vocabularies"]["alert_key"]["values"]) == alert_keys


def test_daemon_bind_result_never_holds_an_address() -> None:
    values = _registry()["vocabularies"]["daemon_bind_result"]["values"]
    assert set(values) == {
        "loopback_only",
        "non_loopback_refused",
        "no_listener",
        "not_observed_by_engine",
    }
    for value in values:
        assert not re.search(r"[0-9.:]|localhost|loopback_addr", value), value


def test_policy_classified_carries_no_text_and_names_the_classifier_role() -> None:
    event = next(e for e in _events() if e["name"] == "policy.classified")
    assert event["fields"]["role"] == {"type": "const", "value": "classifier", "required": "always"}
    assert set(event["fields"]) == {
        "outcome",
        "category",
        "rationale_code",
        "refusal_id",
        "role",
        "model_tag",
        "disagreement",
    }
    # S-86: the disagreement state is a counter label, never a line field (martes.log/1 does not
    # admit it), and it is always required on the counter.
    assert event["fields"]["disagreement"]["values_from"] == "disagreement_state"
    assert event["fields"]["disagreement"]["required"] == "always"
    assert event["counter"]["labels"] == ["outcome", "category", "disagreement"]
    assert "disagreement" not in event["log_fields"]


def test_policy_refused_has_exit_two_and_refusal_id_per_category() -> None:
    event = next(e for e in _events() if e["name"] == "policy.refused")
    assert event["fields"]["exit_code"]["value"] == 2
    assert event["fields"]["refusal_id"]["values_from"] == "refusal_id"
    assert event["fields"]["category"]["values_from"] == "refusing_category"


def test_daemon_bind_check_names_only_a_closed_reason_on_its_line() -> None:
    event = next(e for e in _events() if e["name"] == "daemon_bind_check")
    assert set(event["fields"]) == {"profile", "result", "reason_code", "error_type"}
    assert event["log_fields"] == ["reason_code", "error_type"]
    assert _registry()["vocabularies"]["daemon_profile"]["values"] == ["bare_host", "container"]
    assert "attestation-grade" in _registry()["vocabularies"]["daemon_bind_result"]["note"]


def test_alert_threshold_crossed_names_the_category_only_for_refusal_rate() -> None:
    event = next(e for e in _events() if e["name"] == "alert_threshold_crossed")
    category = event["fields"]["category"]
    assert category["values_from"] == "refusing_category"
    assert "alerts.refusal_rate" in category["required"]


# --- S-31g: the log fields of each event are admitted by martes.log/1, and nothing else is ---


def _vocabulary(name: str) -> list[str]:
    spec = _registry()["vocabularies"][name]
    if "values" in spec:
        return cast(list[str], spec["values"])
    return _vocabulary(cast(str, spec["values_from"]))


def _levels(event: dict[str, Any]) -> list[str]:
    level = event["level"]
    if "value" in level:
        return [cast(str, level["value"])]
    return sorted(set(cast(dict[str, str], level["value_by_outcome"]).values()))


def _value(spec: dict[str, Any]) -> Any:
    kind = spec["type"]
    if kind == "const":
        return spec["value"]
    if kind == "enum":
        listed = spec["values"] if "values" in spec else _vocabulary(spec["values_from"])
        return listed[0]
    if kind == "pattern":
        return "qwen3:4b"
    if kind == "integer":
        return 1
    return 0.5


def _line(event: dict[str, Any], level: str) -> dict[str, Any]:
    """One line of the event at ``level``: every line field that applies at that level, filled."""
    fields = cast(dict[str, dict[str, Any]], event["fields"])
    line: dict[str, Any] = {
        "ts": "2026-11-29T12:00:00.000Z",
        "level": level,
        "component": "martes.obs.test",
        "event": event["log_event"],
        "schema": "martes.log/1",
        "run_id": "r1",
    }
    reason: str | None = None
    for name in sorted(event["log_fields"], key=lambda n: n != "reason_code"):
        spec = fields[name]
        if not (str(spec["required"]).startswith("always") or level == "error"):
            continue
        if name == "error_type":
            assert reason is not None, event["name"]
            line[name] = _registry()["error_type_for_reason"]["map"][reason]
        else:
            line[name] = _value(spec)
            if name == "reason_code":
                reason = str(line[name])
    return line


def test_log_fields_are_declared_fields_and_admitted_by_martes_log() -> None:
    admitted = set(_load("log_record.schema.json")["properties"])
    for event in _events():
        line = set(event["log_fields"])
        assert len(line) == len(event["log_fields"]), event["name"]
        assert line <= set(event["fields"]), event["name"]
        assert line <= admitted, event["name"]
        assert m1_log_fields(event["log_event"]) == frozenset(line), event["name"]
        off_line = set(event["fields"]) - line
        assert off_line.isdisjoint(admitted), (event["name"], off_line & admitted)


def test_every_registry_event_emitted_with_every_line_field_validates_against_martes_log() -> None:
    for event in _events():
        seen: set[str] = set()
        for level in _levels(event):
            line = _line(event, level)
            assert validate_log_record(line) == [], (event["name"], level)
            assert m1_event_issues(line) == [], (event["name"], level)
            seen |= set(line)
        assert set(event["log_fields"]) <= seen, event["name"]


def test_the_forbidden_list_is_the_sixteen_names_of_the_s31g_decision() -> None:
    assert len(_registry()["forbidden_field_names"]) == 16
    assert {"message", "text", "prompt", "reply", "evidence_text"} <= set(
        _registry()["forbidden_field_names"]
    )


# S-31i (SEC-05): every forbidden name, planted on every event at every level of that event.
@pytest.mark.parametrize("name", _registry()["forbidden_field_names"])
def test_a_planted_forbidden_name_fails_martes_log_and_the_registry_check_at_every_level(
    name: str,
) -> None:
    for event in _events():
        for level in _levels(event):
            line = _line(event, level)
            line[name] = "planted"
            assert validate_log_record(line) != [], (event["name"], level, name)
            assert m1_event_issues(line) != [], (event["name"], level, name)


def test_a_planted_off_line_field_fails_martes_log_and_the_registry_check_at_every_level() -> None:
    for event in _events():
        off_line = sorted(set(event["fields"]) - set(event["log_fields"]))
        for level in _levels(event):
            # An off-line registry field, and a name the registry does not declare.
            for name in [*off_line, "note"]:
                line = _line(event, level)
                line[name] = _value(event["fields"][name]) if name in event["fields"] else "planted"
                assert validate_log_record(line) != [], (event["name"], level, name)
                assert m1_event_issues(line) != [], (event["name"], level, name)


# S-31i (SEC-04): the call id is the ledger row key. It is never a log field. The backstop is the
# schema's closed property list: no call_id property, and additionalProperties is false.
def test_the_call_id_is_on_no_line_by_schema_or_registry() -> None:
    log_schema = _load("log_record.schema.json")
    assert "call_id" not in log_schema["properties"]
    assert log_schema["additionalProperties"] is False
    for event in _events():
        assert "call_id" not in event["fields"], event["name"]
        assert "call_id" not in event["log_fields"], event["name"]


@pytest.mark.parametrize("call_id", [17, "0123456789abcdef0123456789abcdef"])
def test_a_call_id_on_a_line_is_refused_by_martes_log_and_by_the_registry(call_id: Any) -> None:
    # Both the sequential row key the ledger uses today and the 128-bit random form the ratified
    # rule describes are refused: neither is a line field.
    base = {
        "ts": "2026-11-29T12:00:00.000Z",
        "level": "info",
        "component": "martes.llm.client",
        "event": "policy_classified",
        "schema": "martes.log/1",
        "run_id": "r1",
        "role": "classifier",
        "model_tag": "qwen3:4b",
    }
    assert validate_log_record(base | {"call_id": call_id}) != []
    assert m1_event_issues(base | {"call_id": call_id}) != []
    assert validate_log_record(base | {"event": "some_future_event", "call_id": call_id}) != []


def _reason_vocabularies_on_error_lines() -> set[str]:
    """Every value a reason_code may take on a line that also carries error_type.

    S-86 (the design record): the key set of ``error_type_for_reason.map`` is the union of
    the ``reason_code`` vocabularies of every registry event whose line carries both fields. It is
    a property of the registry, not a list someone maintains, so a future event that carries both
    fields with a new vocabulary fails this test instead of silently losing its class.
    """
    values: set[str] = set()
    for event in _events():
        if not {"reason_code", "error_type"} <= set(event["log_fields"]):
            continue
        spec = event["fields"]["reason_code"]
        values |= set(spec["values"] if "values" in spec else _vocabulary(spec["values_from"]))
    return values


def test_error_type_map_gives_one_class_per_failure_reason() -> None:
    mapping = _registry()["error_type_for_reason"]["map"]
    reasons = _reason_vocabularies_on_error_lines()
    assert set(mapping) == reasons
    assert len(mapping) == 42  # a silent shrink fails here
    assert set(mapping.values()) == set(_vocabulary("error_type"))
    assert error_type_for_reason("configuration_error") == "ConfigInvalid"
    assert error_type_for_reason("internal_error") == "UnclassifiedError"


def test_every_probe_reason_is_a_config_locked_and_every_cause_is_a_policy_refusal() -> None:
    """F-new16: the probe reasons and the causes each resolve to exactly one class."""
    mapping = _registry()["error_type_for_reason"]["map"]
    for reason in _vocabulary("startup_probe_reason"):
        assert mapping[reason] == "ConfigLocked", reason
    for cause in _vocabulary("classifier_unavailable_cause"):
        assert mapping[cause] == "PolicyRefusal", cause
    assert "ConfigLocked" in _vocabulary("error_type")
    assert "PolicyRefusal" in _vocabulary("error_type")


def test_alert_reason_code_is_the_alert_rows_and_one_line_per_refusing_category() -> None:
    alert_keys = {row["key"].removeprefix("alerts.") for row in _load("m1_alerts.json")["alerts"]}
    categories = _vocabulary("refusing_category")
    expected = (alert_keys - {"refusal_rate"}) | {f"refusal_rate_{c}" for c in categories}
    assert set(_vocabulary("alert_reason_code")) == expected
    assert len(_vocabulary("alert_reason_code")) == len(expected) == 15


# --- S-31h: the policy lines S-42 emits (policy/gate.py) are the ones the registry admits ---


def test_the_s42_policy_lines_carry_only_what_the_registry_admits() -> None:
    assert m1_log_fields("policy_layer1") == frozenset()
    assert m1_log_fields("policy_refused") == frozenset()
    assert m1_log_fields("policy_classified") == frozenset({"role", "model_tag"})
    event = next(e for e in _events() if e["name"] == "policy_classifier_unavailable")
    line = _line(event, "error")
    # S-86: the line's reason is the closed CAUSE (one list, two readers: the line's reason_code
    # and the counter's cause label), and its class is the one the map gives that cause.
    assert line["reason_code"] in _vocabulary("policy_reason_code")
    assert error_type_for_reason(line["reason_code"]) == "PolicyRefusal"
    assert line["error_type"] == "PolicyRefusal"  # the class S-42 raises
    assert validate_log_record(line) == []
    assert m1_event_issues(line) == []
    assert m1_event_issues({**line, "error_type": "ClassifierUnavailable"}) != []
