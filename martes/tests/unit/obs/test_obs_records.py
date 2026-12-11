"""Record building: every formatted line validates; free text never reaches a line (F-30)."""

from __future__ import annotations

import logging
import sys
import uuid

import pytest

from martes.obs.context import run_scope
from martes.obs.counters import m1_vocabulary
from martes.obs.handlers import MartesFormatter
from martes.obs.log import MARTES_FIELDS_ATTR, get_logger
from martes.obs.records import (
    ALERT_REASON_CODES,
    LIBRARY_EVENT,
    build_record,
    error_type_for_reason,
    error_type_name,
    fallback_record,
    finalize,
    format_ts,
    level_name,
    m1_event_issues,
    reason_code_for,
    sanitize_component,
    to_line,
)
from martes.obs.redaction import Redactor, SecretRegistry
from martes.obs.schema import validate_log_line

CANARY = "canary-" + uuid.uuid4().hex
CREATED = 1_795_000_000.123456  # a fixed instant in 2026


def _martes_record(event: str, levelno: int = logging.INFO, **fields: object) -> logging.LogRecord:
    record = logging.LogRecord("martes.test", levelno, __file__, 1, event, None, None)
    setattr(record, MARTES_FIELDS_ATTR, dict(fields))
    record.created = CREATED
    return record


def _library_record(
    name: str, level: int, message: str, exc_info: object = None
) -> logging.LogRecord:
    record = logging.LogRecord(name, level, __file__, 1, message, (), exc_info)  # type: ignore[arg-type]
    record.created = CREATED
    return record


def _format(record: logging.LogRecord) -> str:
    return MartesFormatter().format(record)


def test_ts_is_utc_rfc3339_with_milliseconds() -> None:
    assert format_ts(CREATED) == "2026-11-18T11:06:40.123Z"
    assert format_ts(0.0) == "1970-01-01T00:00:00.000Z"


@pytest.mark.parametrize(
    ("levelno", "name"),
    [
        (5, "debug"),
        (10, "debug"),
        (20, "info"),
        (25, "info"),
        (30, "warning"),
        (40, "error"),
        (50, "error"),
    ],
)
def test_level_mapping(levelno: int, name: str) -> None:
    assert level_name(levelno) == name


def test_a_martes_event_formats_to_a_valid_line() -> None:
    line = _format(_martes_record("egress_denied", logging.WARNING, reason_code="refused_address"))
    assert validate_log_line(line) == []
    assert '"event":"egress_denied"' in line
    assert '"component":"martes.test"' in line


def test_context_fields_are_added() -> None:
    with run_scope("run42"):
        line = _format(_martes_record("stage_started", logging.INFO))
    assert '"run_id":"run42"' in line
    assert validate_log_line(line) == []


@pytest.mark.parametrize(
    "fields",
    [
        {"unknown_field": "x"},
        {"path": "/x?q=1"},
        {"error_message": "no reason code"},
        {"duration_ms": float("nan")},
        {"run_id": "UPPER"},
        {"level": "info"},
    ],
)
def test_an_invalid_record_is_replaced_by_the_fixed_fallback(fields: dict[str, object]) -> None:
    line = _format(_martes_record("some_event", logging.INFO, **fields))
    assert validate_log_line(line) == []
    assert '"event":"log_record_invalid"' in line
    assert '"reason_code":"log_record_invalid"' in line


def test_an_error_event_without_reason_falls_back() -> None:
    line = _format(_martes_record("failed", logging.ERROR))
    assert '"event":"log_record_invalid"' in line


def test_an_invalid_event_name_falls_back() -> None:
    line = _format(_martes_record("Not Snake Case", logging.INFO))
    assert '"event":"log_record_invalid"' in line
    assert "Not Snake" not in line


def test_a_registered_value_never_reaches_a_line() -> None:
    redactor = Redactor(SecretRegistry())
    redactor.registry.register("MARTES_MP_KEY", CANARY)
    raw = build_record(
        created=CREATED,
        level="error",
        component="martes.test",
        event="failed",
        fields={"error_type": "X", "reason_code": "x_failed", "error_message": f"k={CANARY}"},
    )
    line = to_line(finalize(raw, CREATED, redactor))
    assert CANARY not in line
    assert validate_log_line(line) == []


def test_third_party_messages_are_dropped_and_mapped_to_a_stable_event() -> None:
    for level in (logging.DEBUG, logging.INFO, logging.WARNING, logging.ERROR, logging.CRITICAL):
        line = _format(_library_record("httpx", level, f"GET https://h/?k={CANARY} -> 500"))
        assert CANARY not in line
        assert "GET" not in line
        assert validate_log_line(line) == []
        assert f'"event":"{LIBRARY_EVENT}"' in line
        assert '"component":"httpx"' in line


def test_third_party_exception_keeps_the_type_only() -> None:
    try:
        raise ValueError(CANARY)
    except ValueError:
        exc_info = sys.exc_info()
    line = _format(_library_record("lib.sub", logging.ERROR, "failed", exc_info))
    assert CANARY not in line
    assert '"error_type":"ValueError"' in line
    assert '"reason_code":"library_exception_logged"' in line
    assert validate_log_line(line) == []


def test_a_martes_logger_with_a_free_text_message_is_treated_as_third_party() -> None:
    record = _library_record("martes.egress", logging.INFO, f"free text {CANARY}")
    line = _format(record)
    assert CANARY not in line
    assert validate_log_line(line) == []


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("httpx", "httpx"),
        ("pydantic_ai.agent", "pydantic_ai.agent"),
        ("weird name/with:chars", "weird_name_with_chars"),
        (".leading", "_leading"),
        ("", "unnamed_logger"),
        ("x" * 300, "x" * 128),
    ],
)
def test_component_sanitising(name: str, expected: str) -> None:
    assert sanitize_component(name, Redactor(SecretRegistry())) == expected


def test_component_carrying_a_registered_value_is_replaced() -> None:
    redactor = Redactor(SecretRegistry())
    redactor.registry.register("MARTES_MP_KEY", CANARY)
    assert sanitize_component(f"lib.{CANARY}", redactor) == "redacted_logger"


def test_error_type_and_reason_code_helpers() -> None:
    class Coded(Exception):
        reason_code = "refused_address"

    class BadCode(Exception):
        reason_code = "Not Snake"

    assert error_type_name(KeyError) == "KeyError"
    assert error_type_name(None) == "BaseException"
    assert reason_code_for(Coded(), "default_code") == "refused_address"
    assert reason_code_for(BadCode(), "default_code") == "default_code"
    assert reason_code_for(None, "default_code") == "default_code"


def test_fallback_record_is_valid_and_carries_the_run_id() -> None:
    with run_scope("r7"):
        record = fallback_record(CREATED)
    assert record["run_id"] == "r7"
    assert validate_log_line(to_line(record)) == []


def test_get_logger_accepts_only_martes_components() -> None:
    assert get_logger("martes").component == "martes"
    assert get_logger("martes.egress.zones").component == "martes.egress.zones"
    for bad in ("httpx", "martes.", "martes.Egress", "martesx"):
        with pytest.raises(ValueError, match="martes component"):
            get_logger(bad)


def test_run_scope_rejects_bad_ids_and_nesting() -> None:
    with pytest.raises(ValueError, match="run_id"):
        with run_scope("Bad-Id"):
            pass
    with run_scope("outer"), pytest.raises(RuntimeError, match="already active"):
        with run_scope("inner"):
            pass


# --- M1 (plan step S-49): the S-31 event registry is an upper bound on a line's fields ----------


def _m1_line(event: str, level: str = "warning", **fields: object) -> dict[str, object]:
    record: dict[str, object] = {
        "ts": "2026-11-29T12:00:00.000Z",
        "level": level,
        "component": "martes.obs.alerts",
        "event": event,
        "schema": "martes.log/1",
        "run_id": "r1",
    }
    record.update(fields)
    return record


def test_a_record_of_an_event_outside_the_registry_is_not_checked_by_it() -> None:
    assert m1_event_issues(_m1_line("llm_output_attempt_failed", reason_code="other")) == []
    assert m1_event_issues(_m1_line("some_future_event", note="free")) == []


def test_export_failing_admits_only_its_closed_reason_code_at_warning() -> None:
    for reason in m1_vocabulary("export_failure_reason"):
        line = _m1_line("export_failing", reason_code=reason)
        assert m1_event_issues(line) == []
        assert validate_line(line) == []
        assert finalize(line, CREATED) == line
    assert m1_event_issues(_m1_line("export_failing", reason_code="boom: text")) != []
    assert m1_event_issues(_m1_line("export_failing", "info", reason_code="export_timeout")) != []


def test_a_field_outside_the_registry_or_a_forbidden_name_replaces_the_line() -> None:
    for name in ("note", "query", "text", "member_id", "tool_name", "prompt", "evidence_text"):
        line = _m1_line("export_failing", reason_code="export_timeout")
        line[name] = CANARY
        assert m1_event_issues(line) != []
        replaced = finalize(line, CREATED)
        assert replaced["event"] == "log_record_invalid"
        assert CANARY not in str(replaced)


def test_the_alert_line_names_the_alert_in_reason_code_and_nothing_else() -> None:
    assert "refusal_rate_dual_use" in ALERT_REASON_CODES
    assert "validator_failure_rate" in ALERT_REASON_CODES
    assert "classifier_unavailable" in ALERT_REASON_CODES
    assert "refusal_rate_allow" not in ALERT_REASON_CODES  # allow is never a refusal
    assert "refusal_rate" not in ALERT_REASON_CODES  # a refusal-rate line names its category
    assert len(ALERT_REASON_CODES) == 8 + 7  # eight other alerts, and one refusal line per category
    good = _m1_line("alert_threshold_crossed", reason_code="retry_rate")
    assert m1_event_issues(good) == []
    assert finalize(good, CREATED) == good
    for bad in (
        _m1_line("alert_threshold_crossed"),
        _m1_line("alert_threshold_crossed", reason_code="made_up_alert"),
        _m1_line("alert_threshold_crossed", "error", reason_code="retry_rate", error_type="X"),
    ):
        assert m1_event_issues(bad) != []
        assert finalize(bad, CREATED)["event"] == "log_record_invalid"
    # `observed` is a registry field but not a line field (S-31g): it is a counter and summary
    # value, so the line refuses it whatever its value, and martes.log/1 refuses it too.
    observed = _m1_line("alert_threshold_crossed", reason_code="retry_rate", observed=0.5)
    assert m1_event_issues(observed) != []
    assert finalize(observed, CREATED)["event"] == "log_record_invalid"


def test_an_error_line_carries_the_class_its_reason_code_maps_to() -> None:
    line = _m1_line(
        "triage_fetch",
        "error",
        duration_ms=3.0,
        reason_code="dependency_unavailable",
        error_type="DependencyUnavailable",
    )
    assert m1_event_issues(line) == []
    assert validate_line(line) == []
    assert m1_event_issues({**line, "error_type": "DependencyAuthFailed"}) != []  # not its class
    assert m1_event_issues({**line, "error_type": "X"}) != []  # outside the closed vocabulary
    assert m1_event_issues({**line, "level": "warning"}) != []  # error_type only at error level
    assert m1_event_issues({k: v for k, v in line.items() if k != "duration_ms"}) != []
    ok = _m1_line("triage_fetch", "info", duration_ms=12.5)
    assert m1_event_issues(ok) == []
    assert validate_line(ok) == []
    assert m1_event_issues({**ok, "outcome": "ok"}) != []  # the level carries the outcome
    assert m1_event_issues({**ok, "duration_ms": -1}) != []


def test_a_bind_check_failure_is_named_as_a_configuration_error_on_the_line() -> None:
    assert error_type_for_reason("configuration_error") == "ConfigInvalid"
    assert error_type_for_reason("made_up_reason") is None
    line = _m1_line(
        "daemon_bind_check",
        "error",
        reason_code="configuration_error",
        error_type="ConfigInvalid",
    )
    assert m1_event_issues(line) == []
    assert validate_line(line) == []
    # the bind result is not a line field: it stays on the run row and in the doctor summary
    assert m1_event_issues({**line, "result": "no_listener"}) != []


def validate_line(record: dict[str, object]) -> list[object]:
    return list(validate_log_line(to_line(record)))
