"""martes.result/1 and the fd-filter admission rule (the recorded change, item 1)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from martes.obs.schema import (
    LOG_SCHEMA_NAME,
    RESULT_SCHEMA_NAME,
    admitted_line_schema,
    result_record_schema,
    validate_result_line,
    validate_result_record,
)

REQUIRED = ("schema", "ts", "component", "command", "fields")


def result() -> dict[str, Any]:
    return {
        "schema": "martes.result/1",
        "ts": "2026-11-27T15:01:02.345Z",
        "component": "martes.cli",
        "command": "config_show",
        "run_id": "01jdq3v7k2m9x8c4b6n5t0r1a2",
        "fields": {
            "log_level": "info",
            "log_max_bytes": 10485760,
            "spend_cap_per_run": 2.5,
            "mp_key_present": True,
            "openalex_key_present": False,
            "search_key": None,
        },
    }


def log_line() -> str:
    return json.dumps(
        {
            "ts": "2026-11-27T15:01:02.345Z",
            "level": "info",
            "component": "martes.cli",
            "event": "stage_started",
            "schema": "martes.log/1",
        }
    )


def test_schema_shape() -> None:
    schema = result_record_schema()
    assert schema["$id"] == RESULT_SCHEMA_NAME
    assert schema["required"] == list(REQUIRED)
    assert schema["additionalProperties"] is False
    for field, spec in schema["properties"].items():
        assert "amendment 2" in spec["description"] or "T-8" in spec["description"], field


def test_accepts_a_result_with_every_scalar_type() -> None:
    assert validate_result_record(result()) == []
    assert validate_result_line(json.dumps(result()) + "\n") == []


def test_accepts_empty_fields_and_no_run_id() -> None:
    record = result()
    del record["run_id"]
    record["fields"] = {}
    assert validate_result_record(record) == []


@pytest.mark.parametrize("field", REQUIRED)
def test_rejects_a_missing_required_field(field: str) -> None:
    record = result()
    del record[field]
    assert any(
        f"missing required field {field!r}" in i.message for i in validate_result_record(record)
    )


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("component", "martes.llm"),
        ("command", "Config Show"),
        ("schema", "martes.log/1"),
        ("ts", "2026-11-27T15:01:02Z"),
        ("message", "free text"),
    ],
)
def test_rejects_bad_top_level_values(path: str, value: Any) -> None:
    record = result() | {path: value}
    assert validate_result_record(record)


@pytest.mark.parametrize(
    "fields",
    [
        {"Bad-Key": "x"},
        {"nested": {"a": 1}},
        {"listed": [1, 2]},
        {"multi": "two\nlines"},
        {"long": "x" * 1025},
        {f"k{i}": i for i in range(257)},
    ],
)
def test_rejects_non_flat_or_long_fields(fields: dict[str, Any]) -> None:
    assert validate_result_record(result() | {"fields": fields})


def test_fd_filter_admission_rule() -> None:
    assert admitted_line_schema(log_line() + "\n") == LOG_SCHEMA_NAME
    assert admitted_line_schema(json.dumps(result()).encode("utf-8")) == RESULT_SCHEMA_NAME
    for line in ("plain text", "Traceback (most recent call last):", "{}", "", b"\xff"):
        assert admitted_line_schema(line) is None
    hybrid = json.loads(log_line()) | {"fields": {}}
    assert admitted_line_schema(json.dumps(hybrid)) is None
