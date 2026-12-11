"""martes.log/1: the schema accepts every T-8 field and rejects malformed records (S-03a)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import martes
from martes.obs.schema import log_record_schema, validate_log_line, validate_log_record

# The T-8 "Log record schema" table, field by field (design lines 913-925), less error_message:
# S-31i (SEC-03) removes it, since no emitter sets it and no pattern enforced its fixed text.
T8_FIELDS = (
    "ts",
    "level",
    "component",
    "event",
    "schema",
    "run_id",
    "stage",
    "job_id",
    "origin_run_id",
    "duration_ms",
    "endpoint_id",
    "path",
    "model_tag",
    "role",
    "possible_disclosure",
    "payload_class",
    "error_type",
    "reason_code",
)
REQUIRED = ("ts", "level", "component", "event", "schema")


def every_field_record() -> dict[str, Any]:
    """One record carrying every T-8 field: a model_identity_changed error on the daemon zone."""
    return {
        "ts": "2026-11-27T14:03:05.123Z",
        "level": "error",
        "component": "martes.llm.daemon",
        "event": "model_identity_changed",
        "schema": "martes.log/1",
        "run_id": "01jdq3v7k2m9x8c4b6n5t0r1a2",
        "stage": "embed_crops",
        "job_id": "01jdq3v7k2m9x8c4b6n5t0r1a3",
        "origin_run_id": "01jdq3v7k2m9x8c4b6n5t0r1a1",
        "duration_ms": 412.5,
        "endpoint_id": "daemon",
        "path": "/api/embed",
        "model_tag": "embeddinggemma-2:latest",
        "role": "embedding",
        "possible_disclosure": True,
        "payload_class": "paper",
        "error_type": "ModelIdentityChanged",
        "reason_code": "digest_changed_during_call",
    }


def minimal_record() -> dict[str, Any]:
    return {
        "ts": "2026-11-27T14:03:05.000Z",
        "level": "info",
        "component": "martes.cli",
        "event": "stage_started",
        "schema": "martes.log/1",
    }


def test_schema_properties_are_exactly_the_t8_fields() -> None:
    schema = log_record_schema()
    assert set(schema["properties"]) == set(T8_FIELDS)
    assert schema["additionalProperties"] is False
    assert schema["required"] == list(REQUIRED)
    assert schema["$id"] == "martes.log/1"


def test_accepts_a_record_carrying_every_t8_field() -> None:
    record = every_field_record()
    assert set(record) == set(T8_FIELDS)
    assert validate_log_record(record) == []


def test_accepts_a_minimal_record() -> None:
    assert validate_log_record(minimal_record()) == []


@pytest.mark.parametrize("field", REQUIRED)
def test_rejects_a_record_missing_a_required_field(field: str) -> None:
    for record in (minimal_record(), every_field_record()):
        del record[field]
        issues = validate_log_record(record)
        assert any(f"missing required field {field!r}" in i.message for i in issues), issues


def test_rejects_a_field_outside_t8() -> None:
    record = minimal_record()
    record["message"] = "free text has no field to ride in"
    assert validate_log_record(record)


@pytest.mark.parametrize("missing", ["error_type", "reason_code"])
def test_error_level_requires_error_type_and_reason_code(missing: str) -> None:
    record = minimal_record() | {
        "level": "error",
        "error_type": "DependencyUnavailable",
        "reason_code": "daemon_unreachable",
    }
    assert validate_log_record(record) == []
    del record[missing]
    assert validate_log_record(record)


@pytest.mark.parametrize(
    "missing", ["role", "model_tag", "reason_code", "possible_disclosure", "payload_class"]
)
def test_model_identity_changed_requires_its_fields(missing: str) -> None:
    record = every_field_record()
    del record[missing]
    assert validate_log_record(record)


def test_model_identity_changed_must_be_error_level() -> None:
    record = every_field_record() | {"level": "warning"}
    assert validate_log_record(record)


def test_error_message_is_not_a_field_so_no_line_may_carry_one() -> None:
    # S-31i (SEC-03): the free-text field is removed, so a record carrying it is refused whatever
    # its level or reason code. Nothing on a martes.log/1 line is free text.
    for record in (minimal_record(), every_field_record()):
        assert validate_log_record(record | {"error_message": "Fixed text."}), record["event"]
        assert validate_log_record(record | {"error_message": "Fixed text.", "level": "error"})


def test_no_emitter_in_src_names_error_message() -> None:
    # S-31i (SEC-03): the schema refuses the removed field; this scan keeps any emitter from
    # reintroducing it, on a line or in a helper that builds one.
    root = Path(martes.__file__).parent
    hits = [
        str(path.relative_to(root))
        for path in root.rglob("*.py")
        if "error_message" in path.read_text(encoding="utf-8")
    ]
    assert hits == []


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("ts", "2026-11-27T14:03:05Z"),  # no milliseconds
        ("ts", "2026-11-27T14:03:05.123+00:00"),  # UTC designator is Z only
        ("ts", "2026-13-27T14:03:05.123Z"),  # not a calendar date
        ("ts", "2026-11-27T14:03:05.123Z\n"),  # trailing newline
        ("level", "critical"),
        ("schema", "martes.log/2"),
        ("event", "StageStarted"),
        ("event", ""),
        ("component", "has space"),
        ("run_id", "01JDQ3V7K2M9X8C4B6N5T0R1A2"),  # A8: lowercase only
        ("duration_ms", -1),
        ("duration_ms", True),
        ("duration_ms", "12"),
        ("path", "/v1/chat/completions?api_key=x"),  # no query string
        ("path", "v1/chat"),
        ("payload_class", "request_text"),
        ("possible_disclosure", "true"),
    ],
)
def test_rejects_malformed_values(field: str, value: Any) -> None:
    record = every_field_record() | {field: value}
    assert validate_log_record(record), (field, value)


def test_rejects_non_object_records() -> None:
    values: tuple[object, ...] = ([], "line", 3, None)
    for value in values:
        assert validate_log_record(value)


def test_validate_line_accepts_one_terminated_json_line() -> None:
    line = json.dumps(every_field_record()) + "\n"
    assert validate_log_line(line) == []
    assert validate_log_line(line.encode("utf-8")) == []


@pytest.mark.parametrize(
    "line",
    [
        '{"ts":"2026-11-27T14:03:05.000Z","level":"info","level":"debug",'
        '"component":"c","event":"e","schema":"martes.log/1"}',  # duplicate key
        json.dumps(minimal_record()) + "\n" + json.dumps(minimal_record()),  # two records
        json.dumps(minimal_record() | {"duration_ms": 1})[:-1] + ', "x": NaN}',
        "not json",
        "[]",
        "",
    ],
)
def test_validate_line_rejects_bad_lines(line: str) -> None:
    assert validate_log_line(line)


def test_validate_line_rejects_invalid_utf8() -> None:
    assert validate_log_line(b'{"ts": "\xff"}')
